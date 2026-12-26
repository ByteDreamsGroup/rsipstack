//! Writes that start in the receive loop.

use crate::sip::{
    headers::*,
    prelude::{HasHeaders, HeadersExt},
    Method, Request, SipMessage, StatusCode, Version,
};
use crate::transaction::{
    endpoint::{EndpointInnerRef, EndpointOption},
    key::{TransactionKey, TransactionRole},
    transaction::Transaction,
    TransactionReceiver, TransactionState,
};
use crate::transport::{tcp_listener::TcpListenerConnection, udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

async fn serve_tcp(
    token: &CancellationToken,
    option: EndpointOption,
) -> (EndpointInnerRef, TransactionReceiver, SocketAddr) {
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
        .with_option(option)
        .build();
    let incoming = endpoint.incoming_transactions().unwrap();
    let inner = endpoint.inner.clone();
    let mut serving = Box::pin(async move { inner.serve().await });
    // Poll once so the TCP listener is bound before peers connect.
    assert!(futures::poll!(&mut serving).is_pending());
    tokio::spawn(serving);
    (endpoint.inner.clone(), incoming, addr)
}

fn tcp_request(local: SocketAddr, method: &str, branch: &str, call_id: &str) -> String {
    format!(
        "{method} sip:bob@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/TCP {local};branch=z9hG4bK-{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@127.0.0.1>;tag=a1\r\n\
         To: <sip:bob@127.0.0.1>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

async fn read_sip_message(stream: &mut TcpStream, buf: &mut Vec<u8>) -> SipMessage {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let (mut msg, body_start) =
                crate::sip::parser::parse_message_head(&buf[..head_end]).unwrap();
            let content_len = crate::sip::parser::content_length(msg.headers())
                .unwrap()
                .unwrap_or(0);
            let total = body_start + content_len;
            if buf.len() >= total {
                let raw: Vec<u8> = buf.drain(..total).collect();
                let body = raw[body_start..].to_vec();
                match &mut msg {
                    SipMessage::Request(r) => r.body = body,
                    SipMessage::Response(r) => r.body = body,
                }
                return msg;
            }
        }
        let n = stream.read(&mut chunk).await.expect("read stream");
        assert!(n > 0, "peer closed before a full SIP message arrived");
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// A connection with full socket buffers must not delay a second one.
#[tokio::test]
async fn test_full_connection_does_not_delay_another() {
    let token = CancellationToken::new();
    let (endpoint, mut incoming, addr) = serve_tcp(&token, EndpointOption::default()).await;

    let mut peer1 = TcpStream::connect(addr).await.unwrap();
    let _ = socket2::SockRef::from(&peer1).set_recv_buffer_size(4096);
    let invite = tcp_request(
        peer1.local_addr().unwrap(),
        "INVITE",
        "stalled-invite",
        "stalled-call",
    );
    peer1.write_all(invite.as_bytes()).await.unwrap();

    let mut tx1 = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("timeout waiting for peer1 INVITE")
        .unwrap();
    let key1 = tx1.key.clone();
    tx1.reply_with(
        StatusCode::ServiceUnavailable,
        vec![],
        Some(vec![b'x'; 16 * 1024]),
    )
    .await
    .unwrap();
    drop(tx1);
    assert!(endpoint.finished_transactions.contains_key(&key1));

    let mut burst = Vec::with_capacity(invite.len() * 1000);
    for _ in 0..1000 {
        burst.extend_from_slice(invite.as_bytes());
    }
    peer1.write_all(&burst).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut peer2 = TcpStream::connect(addr).await.unwrap();
    let options = tcp_request(
        peer2.local_addr().unwrap(),
        "OPTIONS",
        "healthy-peer",
        "healthy-call",
    );
    peer2.write_all(options.as_bytes()).await.unwrap();

    let mut tx2 = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("second connection timed out waiting for server receive loop")
        .unwrap();
    assert_eq!(tx2.original.method, Method::Options);
    tx2.reply(StatusCode::OK).await.unwrap();

    let mut buf = Vec::new();
    let resp = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut peer2, &mut buf),
    )
    .await
    .expect("second connection timed out waiting for 200 OK");
    assert!(matches!(resp, SipMessage::Response(r) if r.status_code == StatusCode::OK));

    token.cancel();
}

/// A repeated 200 OK still gets its ACK (RFC 3261 §13.2.2.4) after Timer M has
/// moved the ACK into `finished_invite_acks`.
#[tokio::test]
async fn test_repeated_2xx_on_a_stream_gets_its_ack() {
    let token = CancellationToken::new();
    let tl = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection("127.0.0.1:0".parse().unwrap(), None, None)
        .await
        .unwrap();
    tl.add_transport(udp.into());
    let uac_endpoint = EndpointBuilder::new()
        .with_transport_layer(tl)
        .with_cancel_token(token.child_token())
        .with_option(EndpointOption {
            t1: Duration::from_millis(15),
            t1x64: Duration::from_millis(150),
            ..Default::default()
        })
        .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let serve_inner = uac_endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = serve_inner.serve().await;
    });

    let invite = Request {
        method: Method::Invite,
        uri: crate::sip::Uri::try_from(format!("sip:bob@{peer_addr};transport=tcp").as_str())
            .unwrap(),
        headers: vec![
            Via::new("SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK-stream-reack").into(),
            CSeq::new("1 INVITE").into(),
            From::new("<sip:alice@example.com>;tag=stream-reack-from").into(),
            To::new("<sip:bob@example.com>").into(),
            CallId::new("stream-reack@test").into(),
            MaxForwards::new("70").into(),
            Contact::new("<sip:alice@127.0.0.1:5060;transport=tcp>").into(),
            ContentLength::new("0").into(),
        ]
        .into(),
        version: Version::V2,
        body: vec![],
    };
    let key = TransactionKey::from_request(&invite, TransactionRole::Client).unwrap();
    let uac_inner = uac_endpoint.inner.clone();
    let uac_key = key.clone();
    let uac = tokio::spawn(async move {
        let mut tx = Transaction::new_client(uac_key, invite, uac_inner, None);
        tx.send().await.unwrap();
        let first = timeout(Duration::from_secs(2), tx.receive())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, SipMessage::Response(r) if r.status_code == StatusCode::OK));
        while timeout(Duration::from_secs(2), tx.receive())
            .await
            .unwrap()
            .is_some()
        {}
        assert_eq!(tx.state, TransactionState::Terminated);
    });

    let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut read_buf = Vec::new();
    let SipMessage::Request(req) = read_sip_message(&mut stream, &mut read_buf).await else {
        panic!("expected INVITE");
    };
    let ok = format!(
        "SIP/2.0 200 OK\r\n\
         Via: {}\r\n\
         From: {}\r\n\
         To: {};tag=stream-uas-tag\r\n\
         Call-ID: {}\r\n\
         CSeq: {}\r\n\
         Contact: <sip:bob@{peer_addr};transport=tcp>\r\n\
         Content-Length: 0\r\n\r\n",
        req.via_header().unwrap().value(),
        req.from_header().unwrap().value(),
        req.to_header().unwrap().value(),
        req.call_id_header().unwrap().value(),
        req.cseq_header().unwrap().value(),
    );
    stream.write_all(ok.as_bytes()).await.unwrap();
    let ack1 = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut stream, &mut read_buf),
    )
    .await
    .expect("timeout waiting for initial ACK");
    assert!(matches!(ack1, SipMessage::Request(r) if r.method == Method::Ack));

    timeout(Duration::from_secs(2), uac).await.unwrap().unwrap();
    assert!(uac_endpoint.inner.finished_invite_acks.contains_key(&key));

    stream.write_all(ok.as_bytes()).await.unwrap();
    let ack2 = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut stream, &mut read_buf),
    )
    .await
    .expect("timeout waiting for re-ACK over stream");
    assert!(matches!(ack2, SipMessage::Request(r) if r.method == Method::Ack));
    token.cancel();
}

/// A repeated INVITE gets its 486 again (RFC 3261 §17.2.1). Behind a 200 it is
/// absorbed (RFC 6026 §7.1).
#[tokio::test]
async fn test_repeated_invite_on_a_stream() {
    let token = CancellationToken::new();
    let (endpoint, mut incoming, addr) = serve_tcp(&token, EndpointOption::default()).await;
    let mut peer = TcpStream::connect(addr).await.unwrap();
    let local = peer.local_addr().unwrap();
    let mut buf = Vec::new();

    let invite_486 = tcp_request(local, "INVITE", "repeat-486", "repeat-486-call");
    peer.write_all(invite_486.as_bytes()).await.unwrap();
    let mut tx = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .unwrap()
        .unwrap();
    tx.reply(StatusCode::BusyHere).await.unwrap();
    let key = tx.key.clone();
    drop(tx);
    let resp = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut peer, &mut buf),
    )
    .await
    .unwrap();
    assert!(matches!(resp, SipMessage::Response(r) if r.status_code == StatusCode::BusyHere));
    assert!(endpoint.finished_transactions.contains_key(&key));

    peer.write_all(invite_486.as_bytes()).await.unwrap();
    let resp = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut peer, &mut buf),
    )
    .await
    .expect("repeated INVITE behind 486 must get 486 again");
    assert!(matches!(resp, SipMessage::Response(r) if r.status_code == StatusCode::BusyHere));

    let invite_200 = tcp_request(local, "INVITE", "repeat-200", "repeat-200-call");
    peer.write_all(invite_200.as_bytes()).await.unwrap();
    let mut tx = timeout(Duration::from_secs(2), incoming.recv())
        .await
        .unwrap()
        .unwrap();
    tx.reply(StatusCode::OK).await.unwrap();
    let SipMessage::Response(resp) = timeout(
        Duration::from_secs(2),
        read_sip_message(&mut peer, &mut buf),
    )
    .await
    .unwrap() else {
        panic!("expected 200 OK");
    };
    assert_eq!(resp.status_code, StatusCode::OK);
    let to_tag = resp
        .to_header()
        .unwrap()
        .tag()
        .unwrap()
        .unwrap()
        .value()
        .to_string();
    let ack = format!(
        "ACK sip:bob@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/TCP {local};branch=z9hG4bK-repeat-200-ack\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@127.0.0.1>;tag=a1\r\n\
         To: <sip:bob@127.0.0.1>;tag={to_tag}\r\n\
         Call-ID: repeat-200-call\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    );
    peer.write_all(ack.as_bytes()).await.unwrap();
    let delivered = timeout(Duration::from_secs(2), tx.receive())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(delivered, SipMessage::Request(r) if r.method == Method::Ack));
    assert_eq!(tx.state, TransactionState::Terminated);
    assert!(endpoint.finished_transactions.contains_key(&tx.key));

    peer.write_all(invite_200.as_bytes()).await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(250),
            read_sip_message(&mut peer, &mut buf)
        )
        .await
        .is_err(),
        "repeated INVITE over TCP behind 200 must get no second response"
    );
    assert!(incoming.try_recv().is_err());

    token.cancel();
}
