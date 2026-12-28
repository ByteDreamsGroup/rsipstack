use crate::transport::{
    channel::ChannelConnection, stream::StreamConnectionInner, SipAddr, SipConnection,
    TransportEvent,
};
use crate::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc::unbounded_channel,
    time::timeout,
};

/// Far below the 32 seconds after which the kernel ends such a connection itself.
const LIMIT: Duration = Duration::from_secs(10);

const INVITE: &str = "INVITE sip:bob@localhost SIP/2.0\r\n\
    Via: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK-test\r\n\
    From: <sip:alice@localhost>;tag=a\r\n\
    To: <sip:bob@localhost>\r\n\
    Call-ID: test@localhost\r\n\
    CSeq: 1 INVITE\r\n\
    Content-Length: 0\r\n\r\n";

pub(crate) async fn test_connection() -> Result<(SipAddr, SipConnection)> {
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
async fn late_reader_gets_every_answer() -> Result<()> {
    use futures::FutureExt;
    let (addr, conn) = test_connection().await?;
    let (socket, mut peer) = tokio::io::duplex(1024);
    let (read, write) = tokio::io::split(socket);
    let stream = Arc::new(StreamConnectionInner::new(addr.clone(), addr, read, write));
    let (sender, mut events) = unbounded_channel();
    let served = stream.clone();
    tokio::spawn(async move { served.serve_loop(sender, conn, Duration::ZERO).await });
    // The serve loop now waits. Only a send can tell it that bytes are left to write.
    tokio::task::yield_now().await;
    let exchange = async {
        for index in 0..4096 {
            stream
                .send_raw(&[index as u8; 1024])
                .now_or_never()
                .expect("send waited")?;
        }
        let mut buf = [0; 1024];
        for index in 0..2 {
            peer.read_exact(&mut buf).await?;
            assert_eq!(buf, [index as u8; 1024]);
        }
        peer.write_all(b"\r\n\r\n").await?;
        peer.write_all(INVITE.as_bytes()).await?;
        assert!(matches!(
            events.recv().await,
            Some(TransportEvent::Incoming(..))
        ));
        for index in 2..4096 {
            peer.read_exact(&mut buf).await?;
            assert_eq!(buf, [index as u8; 1024]);
        }
        peer.read_exact(&mut buf[..2]).await?;
        assert_eq!(&buf[..2], b"\r\n");
        Ok(())
    };
    timeout(LIMIT, exchange).await.expect("answers missing")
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
        Ok((addr, TlsConnector::from(Arc::new(config))))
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
        peer.write_all(INVITE.as_bytes()).await?;
        let mut tx = incoming.recv().await.unwrap();
        let Some(SipConnection::Tls(conn)) = tx.connection.clone() else {
            panic!("expected TLS")
        };
        tx.reply_with(StatusCode::Ringing, vec![], Some(vec![b'a'; 32768]))
            .await?;
        // Each repeat makes the server send its answer again.
        let repeat = async {
            while peer.write_all(INVITE.as_bytes()).await.is_ok() {}
            closed.cancelled().await;
        };
        tokio::select! {
            result = timeout(LIMIT, closed.cancelled()) => result.expect("connection still open"),
            _ = repeat => {}
            msg = tx.receive() => panic!("unexpected transaction event: {msg:?}"),
        }
        // Even a retained connection handle must not keep the socket open.
        let _ = timeout(LIMIT, tokio::io::copy(&mut peer, &mut tokio::io::sink()))
            .await
            .expect("socket still open");
        assert!(conn.send_raw(b"late").await.is_err());

        let exchange = async {
            other
                .write_all(INVITE.replace("test", "other").as_bytes())
                .await?;
            let mut other_tx = incoming.recv().await.unwrap();
            other_tx.reply(StatusCode::OK).await?;
            let mut status = [0; 14];
            other.read_exact(&mut status).await?;
            assert_eq!(&status, b"SIP/2.0 200 OK");
            Ok(())
        };
        timeout(LIMIT, exchange).await.expect("other peer blocked")
    }
}
