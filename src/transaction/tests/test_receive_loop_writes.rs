//! Writes that start in the receive loop.

use crate::sip::{Method, StatusCode};
use crate::transport::{tcp_listener::TcpListenerConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

fn tcp_request(peer: &TcpStream, method: &str) -> String {
    let local = peer.local_addr().unwrap();
    format!(
        "{method} sip:bob@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/TCP {local};branch=z9hG4bK-{method}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@127.0.0.1>;tag=a1\r\n\
         To: <sip:bob@127.0.0.1>\r\n\
         Call-ID: {method}-call\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// A connection with full socket buffers must not delay a second one.
#[tokio::test]
async fn test_full_connection_does_not_delay_another() {
    let token = CancellationToken::new();
    let tl = TransportLayer::new(token.child_token());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    tl.add_transport(TcpListenerConnection::new(addr, None).await.unwrap().into());
    let endpoint = EndpointBuilder::new()
        .with_transport_layer(tl)
        .with_cancel_token(token.child_token())
        .build();
    let mut incoming = endpoint.incoming_transactions().unwrap();
    let inner = endpoint.inner.clone();
    let mut serving = Box::pin(async move { inner.serve().await });
    // Poll once so the TCP listener is bound before peers connect.
    assert!(futures::poll!(&mut serving).is_pending());
    tokio::spawn(serving);

    // The first peer repeats an INVITE and reads none of the large answers.
    let mut full = TcpStream::connect(addr).await.unwrap();
    let _ = socket2::SockRef::from(&full).set_recv_buffer_size(4096);
    let invite = tcp_request(&full, "INVITE");
    full.write_all(invite.as_bytes()).await.unwrap();
    let mut tx = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("timeout waiting for the INVITE")
        .unwrap();
    let body = Some(vec![b'x'; 16 * 1024]);
    tx.reply_with(StatusCode::ServiceUnavailable, vec![], body)
        .await
        .unwrap();
    drop(tx);
    let burst = invite.repeat(1000);
    full.write_all(burst.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut other = TcpStream::connect(addr).await.unwrap();
    let options = tcp_request(&other, "OPTIONS");
    other.write_all(options.as_bytes()).await.unwrap();
    let mut tx = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("the second connection waits for the first")
        .unwrap();
    assert_eq!(tx.original.method, Method::Options);
    tx.reply(StatusCode::OK).await.unwrap();
    let mut answer = [0; 4096];
    let n = timeout(Duration::from_secs(2), other.read(&mut answer))
        .await
        .expect("timeout waiting for the 200")
        .unwrap();
    assert!(answer[..n].starts_with(b"SIP/2.0 200"));
    token.cancel();
}
