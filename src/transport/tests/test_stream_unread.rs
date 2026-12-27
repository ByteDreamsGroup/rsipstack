use crate::transport::{
    channel::ChannelConnection, stream::StreamConnectionInner, SipAddr, SipConnection,
    TransportEvent,
};
use crate::Result;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc::unbounded_channel,
    time::timeout,
};

const OPTIONS: &str = "OPTIONS sip:bob@localhost SIP/2.0\r\n\
    Via: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK-test\r\n\
    From: <sip:alice@localhost>;tag=a\r\n\
    To: <sip:bob@localhost>\r\n\
    Call-ID: test@localhost\r\n\
    CSeq: 1 OPTIONS\r\n\
    Content-Length: 0\r\n\r\n";

async fn test_connection() -> Result<(SipAddr, SipConnection)> {
    let addr = SipAddr::from(SocketAddr::from(([127, 0, 0, 1], 5061)));
    let conn = ChannelConnection::create_connection(
        unbounded_channel().1,
        unbounded_channel().0,
        addr.clone(),
        None,
    )
    .await?;
    Ok((addr, conn.into()))
}

#[tokio::test]
async fn only_a_pending_write_limits_incoming_requests() -> Result<()> {
    let ack = OPTIONS
        .replace("OPTIONS", "ACK")
        .replace("Length: 0", "Length: 32768")
        + &"a".repeat(32768);
    let requests = ack.repeat(64);
    for pending in [true, false] {
        let (addr, conn) = test_connection().await?;
        let (writer, mut peer) = tokio::io::duplex(1);
        let stream = StreamConnectionInner::new(addr.clone(), addr, requests.as_bytes(), writer);
        let (sender, events) = unbounded_channel();
        let mut first = Box::pin(stream.send_raw(b"ab"));
        assert!(futures::poll!(first.as_mut()).is_pending());
        let mut next = Box::pin(stream.send_raw(b"c"));
        assert!(futures::poll!(next.as_mut()).is_pending());
        // The first message is out. The next one waits and has not taken the writer yet.
        assert_eq!(peer.read_u8().await?, b'a');
        first.await?;
        if pending {
            // The ACK headers put the last request over 2 MiB.
            assert!(stream
                .serve_loop(sender, conn, Duration::ZERO)
                .await
                .is_err());
            assert_eq!(events.len(), 63);
            assert!(timeout(Duration::from_secs(1), next)
                .await
                .unwrap()
                .is_err());
            // The writer is ready again, but the connection has ended.
            assert_eq!(peer.read_u8().await?, b'b');
            assert!(stream.send_raw(b"d").await.is_err());
        } else {
            drop(next);
            stream.serve_loop(sender, conn, Duration::ZERO).await?;
            assert_eq!(events.len(), 64);
        }
    }
    Ok(())
}

#[tokio::test]
async fn late_reader_gets_every_answer() -> Result<()> {
    let (addr, conn) = test_connection().await?;
    let (stream, mut peer) = tokio::io::duplex(1024);
    let (read, write) = tokio::io::split(stream);
    let stream = StreamConnectionInner::new(addr.clone(), addr, read, write);
    let (sender, mut events) = unbounded_channel();
    let serve = stream.serve_loop(sender, conn, Duration::ZERO);
    let answer = format!(
        "SIP/2.0 200 OK\r\nContent-Length: 4096\r\n\r\n{}",
        "a".repeat(4096)
    );
    let exchange = async {
        let mut send =
            futures::future::try_join_all((0..2048).map(|_| stream.send_raw(answer.as_bytes())));
        assert!(futures::poll!(&mut send).is_pending());
        // Responses do not count, even when they alone exceed 2 MiB.
        peer.write_all(answer.repeat(512).as_bytes()).await?;
        peer.write_all(OPTIONS.repeat(2048).as_bytes()).await?;
        for _ in 0..512 + 2048 {
            assert!(matches!(
                events.recv().await,
                Some(TransportEvent::Incoming(..))
            ));
        }
        let read = async {
            let mut buf = vec![0; answer.len()];
            for _ in 0..2048 {
                peer.read_exact(&mut buf).await?;
                assert_eq!(buf, answer.as_bytes());
            }
            Ok::<_, crate::Error>(())
        };
        tokio::try_join!(send, read)?;
        Ok::<_, crate::Error>(())
    };
    tokio::select! {
        result = serve => panic!("connection ended before the peer read its answers: {result:?}"),
        result = timeout(Duration::from_secs(10), exchange) => result.expect("answers timed out"),
    }
}

#[cfg(feature = "rustls")]
mod tls {
    use super::*;
    use crate::{
        platform::CancellationToken,
        sip::StatusCode,
        transaction::endpoint::TransportEventInspector,
        transport::{stream::StreamConnection, TlsConfig, TlsListenerConnection},
        EndpointBuilder,
    };
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    struct Closed(CancellationToken);

    #[async_trait::async_trait]
    impl TransportEventInspector for Closed {
        async fn handle(&self, event: TransportEvent) -> Option<TransportEvent> {
            if matches!(event, TransportEvent::Closed(_)) {
                self.0.cancel();
            }
            Some(event)
        }
    }

    async fn listen(endpoint: &crate::transaction::Endpoint) -> Result<(SocketAddr, TlsConnector)> {
        let (cert, key) = super::super::test_tls_reload::generate_test_cert("localhost")?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let listener = TlsListenerConnection::new(
            addr,
            None,
            TlsConfig {
                cert: Some(cert.into_bytes()),
                key: Some(key.into_bytes()),
                ..Default::default()
            },
        )
        .await?;
        listener
            .serve_listener(endpoint.inner.transport_layer.inner.clone())
            .await?;
        Ok((addr, TlsConnector::from(std::sync::Arc::new(config))))
    }

    #[tokio::test]
    async fn closes_only_the_peer_that_does_not_read() -> Result<()> {
        let closed = CancellationToken::new();
        let endpoint = EndpointBuilder::new()
            .with_transport_inspector(Box::new(Closed(closed.clone())))
            .build();
        let mut incoming = endpoint.incoming_transactions()?;
        let (addr, connector) = listen(&endpoint).await?;
        tokio::spawn(async move { endpoint.serve().await });
        let connect = || async {
            connector
                .connect(
                    "localhost".try_into().unwrap(),
                    TcpStream::connect(addr).await?,
                )
                .await
        };
        let mut peer = connect().await?;
        let mut other = connect().await?;
        peer.write_all(OPTIONS.as_bytes()).await?;
        let limit = Duration::from_secs(5);
        let mut tx = timeout(limit, incoming.recv()).await.unwrap().unwrap();
        let Some(SipConnection::Tls(conn)) = tx.connection.clone() else {
            panic!("expected TLS")
        };

        // Fill the socket and leave a second send waiting for the writer.
        let data = format!(
            "SIP/2.0 200 OK\r\nContent-Length: 32768\r\n\r\n{}",
            "a".repeat(32768)
        )
        .repeat(256);
        let mut writing = std::pin::pin!(conn.send_raw(data.as_bytes()));
        assert!(futures::poll!(&mut writing).is_pending());
        let mut waiting = std::pin::pin!(tx.reply(StatusCode::OK));
        assert!(futures::poll!(&mut waiting).is_pending());
        peer.write_all(OPTIONS.repeat(2049).as_bytes()).await?;
        peer.flush().await?;
        // The queued reply ends although the first send still holds the writer.
        assert!(timeout(limit, waiting)
            .await
            .expect("reply still queued")
            .is_err());
        assert!(timeout(limit, writing)
            .await
            .expect("write still blocked")
            .is_err());
        timeout(limit, closed.cancelled())
            .await
            .expect("TLS close waited for the peer to read");
        // The socket is released although a handle of the connection is left.
        let _ = timeout(limit, tokio::io::copy(&mut peer, &mut tokio::io::sink()))
            .await
            .expect("socket still open");
        assert!(conn.send_raw(b"late").await.is_err());

        other
            .write_all(OPTIONS.replace("test", "other").as_bytes())
            .await?;
        let mut other_tx = timeout(limit, incoming.recv())
            .await
            .expect("other request was not delivered")
            .unwrap();
        other_tx.reply(StatusCode::OK).await?;
        let mut status = [0; 14];
        timeout(limit, other.read_exact(&mut status))
            .await
            .expect("other peer got no answer")?;
        assert_eq!(&status, b"SIP/2.0 200 OK");
        Ok(())
    }
}
