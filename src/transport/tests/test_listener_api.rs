use crate::{
    platform::CancellationToken,
    transport::{
        SipConnection, TcpListenerConnection, TransportLayer, WebSocketListenerConnection,
    },
    Result,
};
use std::{net::SocketAddr, time::Duration};

/// Test new TcpListenerConnection API
#[tokio::test]
async fn test_tcp_listener_connection_api() -> Result<()> {
    // Create TCP listener connection with a specific port to avoid conflicts
    let socket_addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let tcp_listener = TcpListenerConnection::new(socket_addr, None).await?;

    // Get the address (should be the same as input since we don't bind in new())
    let bound_addr = tcp_listener.get_addr().clone();

    println!(
        "Successfully created TCP listener using new API: {:?}",
        bound_addr
    );

    // Test that we can get the address
    assert_eq!(
        bound_addr.r#type,
        Some(crate::sip::transport::Transport::Tcp)
    );
    assert_eq!(bound_addr.addr.host.to_string(), "127.0.0.1");

    Ok(())
}

/// Test new WebSocketListenerConnection API
#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_websocket_listener_connection_api() -> Result<()> {
    // Create WebSocket listener connection
    let socket_addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let ws_listener = WebSocketListenerConnection::new(socket_addr, None, false).await?;

    // Get the address (should be the same as input since we don't bind in new())
    let bound_addr = ws_listener.get_addr().clone();

    println!(
        "Successfully created WebSocket listener using new API: {:?}",
        bound_addr
    );

    // Test that we can get the address
    assert_eq!(
        bound_addr.r#type,
        Some(crate::sip::transport::Transport::Ws)
    );
    assert_eq!(bound_addr.addr.host.to_string(), "127.0.0.1");

    let wss_listener = WebSocketListenerConnection::new(socket_addr, None, true).await?;
    assert_eq!(
        wss_listener.get_addr().r#type,
        Some(crate::sip::transport::Transport::Wss)
    );

    Ok(())
}

/// Reserves a free loopback port (listeners bind lazily in `serve_listens`).
fn free_port() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    probe.local_addr().expect("probe addr")
}

/// The accept loop must stop when the transport layer is cancelled, closing the
/// listening socket even while the `TransportLayer` itself is still alive.
async fn assert_listener_closed_on_cancel(listener: SipConnection, addr: SocketAddr) {
    let cancel = CancellationToken::new();
    let transport_layer = TransportLayer::new(cancel.clone());
    transport_layer.add_transport(listener);
    transport_layer
        .serve_listens()
        .await
        .expect("serve listeners");
    tokio::net::TcpStream::connect(addr)
        .await
        .expect("listener accepts before cancel");

    cancel.cancel();
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener on {addr} still accepting after cancel");
}

#[tokio::test]
async fn test_tcp_listener_closed_on_cancel() -> Result<()> {
    let addr = free_port();
    let listener = TcpListenerConnection::new(addr, None).await?;
    assert_listener_closed_on_cancel(listener.into(), addr).await;
    Ok(())
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_websocket_listener_closed_on_cancel() -> Result<()> {
    let addr = free_port();
    let listener = WebSocketListenerConnection::new(addr, None, false).await?;
    assert_listener_closed_on_cancel(listener.into(), addr).await;
    Ok(())
}

#[cfg(feature = "rustls")]
async fn tls_listener(addr: SocketAddr) -> Result<SipConnection> {
    use crate::transport::{TlsConfig, TlsListenerConnection};

    let (cert, key) = super::test_tls_reload::generate_test_cert("localhost")?;
    let config = TlsConfig {
        cert: Some(cert.into_bytes()),
        key: Some(key.into_bytes()),
        ..Default::default()
    };
    Ok(TlsListenerConnection::new(addr, None, config).await?.into())
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn test_tls_listener_closed_on_cancel() -> Result<()> {
    let addr = free_port();
    assert_listener_closed_on_cancel(tls_listener(addr).await?, addr).await;
    Ok(())
}

#[cfg(any(feature = "rustls", feature = "websocket"))]
async fn assert_handshake_timeout(listener: SipConnection, addr: SocketAddr) -> Result<()> {
    use std::io::{ErrorKind, Read};

    let cancel = CancellationToken::new();
    let layer = TransportLayer::new(cancel.clone());
    let (tx, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    let paused = std::sync::Arc::new(tokio::sync::Notify::new());
    layer.set_whitelist({
        let paused = paused.clone();
        move |_| {
            tx.send(()).unwrap();
            let paused = paused.clone();
            async move {
                paused.notified().await;
                true
            }
        }
    });
    layer.add_transport(listener);
    layer.serve_listens().await?;
    let mut client = tokio::net::TcpStream::connect(addr).await?.into_std()?;
    accepted.recv().await.expect("listener accepted connection");
    // The handshake and its limit start in paused time.
    tokio::time::pause();
    paused.notify_one();
    // Paused time advances only after the spawned handshake has run and is pending.
    tokio::time::sleep(Duration::from_millis(9950)).await;
    let mut buf = [0];
    assert_eq!(
        client.read(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(1)))?;
    assert_eq!(client.read(&mut buf)?, 0);
    cancel.cancel();
    Ok(())
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_websocket_handshake_timeout() -> Result<()> {
    let addr = free_port();
    let listener = WebSocketListenerConnection::new(addr, None, false).await?;
    assert_handshake_timeout(listener.into(), addr).await
}

#[cfg(feature = "rustls")]
#[tokio::test]
async fn test_tls_handshake_timeout() -> Result<()> {
    let addr = free_port();
    assert_handshake_timeout(tls_listener(addr).await?, addr).await
}

/// A listener on `::` accepts IPv4 clients too; their connections have the
/// IPv4 address, not `::ffff:a.b.c.d`.
#[tokio::test]
async fn test_tcp_dual_stack_listener_reports_ipv4_peer_as_ipv4() -> Result<()> {
    let probe = std::net::TcpListener::bind("[::]:0").expect("bind probe");
    let port = probe.local_addr()?.port();
    drop(probe);
    let cancel = CancellationToken::new();
    let transport_layer = TransportLayer::new(cancel.clone());
    let mut events = transport_layer
        .inner
        .transport_rx
        .lock()
        .take()
        .expect("transport events");
    transport_layer.add_transport(
        TcpListenerConnection::new(SocketAddr::from(([0u16; 8], port)), None)
            .await?
            .into(),
    );
    transport_layer.serve_listens().await?;
    let client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let remote = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match events.recv().await {
                Some(crate::transport::TransportEvent::New(conn)) => {
                    break conn.get_remote_addr().cloned();
                }
                Some(_) => continue,
                None => break None,
            }
        }
    })
    .await
    .expect("a new connection");
    let remote = remote.expect("remote address").get_socketaddr()?;
    assert_eq!(remote, client.local_addr()?);
    cancel.cancel();
    Ok(())
}

/// A WebSocket client reaches a server on an IPv6 address: the URL has
/// the address in brackets (`ws://[::1]:port/`).
#[cfg(feature = "websocket")]
#[tokio::test]
async fn test_websocket_connects_over_ipv6() -> Result<()> {
    let probe = std::net::TcpListener::bind("[::1]:0").expect("bind probe");
    let addr = probe.local_addr()?;
    drop(probe);
    let cancel = CancellationToken::new();
    let transport_layer = TransportLayer::new(cancel.clone());
    transport_layer.add_transport(
        WebSocketListenerConnection::new(addr, None, false)
            .await?
            .into(),
    );
    transport_layer.serve_listens().await?;
    let remote = crate::transport::SipAddr {
        r#type: Some(crate::sip::transport::Transport::Ws),
        addr: addr.into(),
    };
    let conn = tokio::time::timeout(
        Duration::from_secs(2),
        crate::transport::websocket::WebSocketConnection::connect_with_path(&remote, None, None),
    )
    .await
    .expect("connects in time")?;
    let conn = crate::transport::SipConnection::WebSocket(conn);
    assert!(conn.get_addr().get_socketaddr()?.is_ipv6());
    cancel.cancel();
    Ok(())
}
