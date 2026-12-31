//! Client connections that start from a chosen local address.

use tokio::net::TcpListener;

use crate::{
    sip::transport::Transport,
    transport::{tcp::TcpConnection, SipAddr},
};

// Linux accepts the whole of 127.0.0.0/8 on the loopback interface.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_client_starts_from_the_local_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = SipAddr::new(Transport::Tcp, listener.local_addr().unwrap().into());
    let local = "127.0.0.2:0".parse().unwrap();

    let _connection = TcpConnection::connect_from(&remote, Some(local), None)
        .await
        .unwrap();
    let (_stream, peer) = listener.accept().await.unwrap();

    assert_eq!(peer.ip(), local.ip());
}

#[tokio::test]
async fn tcp_client_reports_a_local_address_of_another_host() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = SipAddr::new(Transport::Tcp, listener.local_addr().unwrap().into());
    let local = "192.0.2.1:0".parse().unwrap();

    assert!(TcpConnection::connect_from(&remote, Some(local), None)
        .await
        .is_err());
}
