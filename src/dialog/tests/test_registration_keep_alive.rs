//! `Registration::keep_alive` refreshes on the expiry the registrar granted,
//! not the one it requested (issue 210). Registrars often grant less than
//! requested, and say so only in the Contact `expires` of the 200 OK.
use crate::dialog::registration::{RefreshOutcome, Registration};
use crate::sip::message::HeadersExt;
use crate::sip::{headers::*, Method, StatusCode, Uri};
use crate::transaction::TransactionReceiver;
use crate::transport::{udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::time::Duration;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio_util::sync::CancellationToken;

async fn udp_endpoint(
    token: &CancellationToken,
    ua: &str,
) -> crate::Result<(crate::transaction::endpoint::Endpoint, u16)> {
    let tl = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(token.child_token()),
    )
    .await?;
    let port = udp.get_addr().addr.port.map(u16::from).unwrap_or(0);
    tl.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_user_agent(ua)
        .with_transport_layer(tl)
        .with_cancel_token(token.child_token())
        .build();
    let inner = endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = inner.serve().await;
    });
    Ok((endpoint, port))
}

/// Registrar: answers every REGISTER with 200 OK, granting `granted` seconds
/// on the echoed Contact. Reports each REGISTER as it arrives.
fn spawn_registrar(mut incoming: TransactionReceiver, granted: u32) -> UnboundedReceiver<()> {
    let (seen_tx, seen_rx) = unbounded_channel();
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            if tx.original.method != Method::Register {
                continue;
            }
            let _ = seen_tx.send(());
            let contact = tx
                .original
                .contact_header()
                .expect("REGISTER carries a Contact")
                .typed()
                .expect("parsable Contact");
            let granted = Contact::new(format!("<{}>;expires={granted}", contact.uri));
            tokio::spawn(async move {
                tx.reply_with(StatusCode::OK, vec![granted.into()], None)
                    .await
                    .expect("reply 200");
            });
        }
    });
    seen_rx
}

#[tokio::test]
async fn test_keep_alive_refreshes_on_granted_expiry() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (registrar, registrar_port) = udp_endpoint(&token, "rsipstack-registrar").await?;
    let (ua, _) = udp_endpoint(&token, "rsipstack-ua").await?;
    let mut seen = spawn_registrar(registrar.incoming_transactions()?, 2);

    // Ask for 240 s; the registrar grants 2 s, so the next REGISTER is due
    // after 1 s (75%, floored), not after 180 s.
    let server = Uri::try_from(format!("sip:127.0.0.1:{registrar_port}").as_str())?;
    let mut registration = Registration::new(ua.inner.clone(), None);
    let keep_alive_token = token.child_token();
    let (outcome_tx, mut outcome_rx) = unbounded_channel();
    tokio::spawn(async move {
        registration
            .keep_alive(server, 240, keep_alive_token, |outcome| {
                let _ = outcome_tx.send(matches!(outcome, RefreshOutcome::Registered(_)));
            })
            .await;
    });

    for n in 1..=2 {
        tokio::time::timeout(Duration::from_secs(3), seen.recv())
            .await
            .unwrap_or_else(|_| panic!("REGISTER #{n} not sent on the granted expiry"));
        let registered = tokio::time::timeout(Duration::from_secs(3), outcome_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("no outcome for REGISTER #{n}"));
        assert_eq!(registered, Some(true), "REGISTER #{n} should succeed");
    }

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn registration_contact_on_challenge_and_refresh() -> crate::Result<()> {
    use crate::dialog::authenticate::Credential;

    let token = CancellationToken::new();
    let (registrar, port) = udp_endpoint(&token, "registrar").await?;
    let (ua, ua_port) = udp_endpoint(&token, "ua").await?;
    let mut incoming = registrar.incoming_transactions()?;
    let server = Uri::try_from(format!("sip:127.0.0.1:{port}").as_str())?;
    let explicit = Contact::new("<sip:alice@contact.example.org:5080;transport=tcp>;ob").typed()?;
    let old = Contact::new("<sip:alice@192.0.2.1:5060>").typed()?;
    let observed = Contact::new(format!("<sip:alice@127.0.0.1:{ua_port}>")).typed()?;

    for contact in [Some(explicit), None] {
        let mut registration = Registration::new(
            ua.inner.clone(),
            Some(Credential {
                username: "alice".into(),
                password: "secret".into(),
                ..Default::default()
            }),
        );
        registration.contact = contact.clone();
        registration.public_address = Some(old.uri.host_with_port.clone());

        let respond = async {
            for (i, generated) in [&old, &observed, &observed].into_iter().enumerate() {
                let mut tx = incoming.recv().await.unwrap();
                let sent = tx.original.contact_header()?.typed()?;
                assert_eq!(&sent, contact.as_ref().unwrap_or(generated));
                if i == 0 {
                    let challenge =
                        WwwAuthenticate::new(r#"Digest realm="example.org", nonce="abc""#);
                    tx.reply_with(StatusCode::Unauthorized, vec![challenge.into()], None)
                        .await?;
                } else {
                    tx.reply(StatusCode::OK).await?;
                }
            }
            Ok::<_, crate::Error>(())
        };
        let register = async {
            for _ in 0..2 {
                let response = registration.register(server.clone(), None).await?;
                assert_eq!(response.status_code, StatusCode::OK);
                assert_eq!(registration.contact, contact);
                assert_eq!(
                    registration.public_address.as_ref(),
                    Some(&observed.uri.host_with_port)
                );
            }
            Ok::<_, crate::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(register, respond)
        })
        .await
        .expect("REGISTER, retry and refresh")?;
    }
    token.cancel();
    Ok(())
}

#[tokio::test]
async fn registration_uses_given_connection_through_challenge() -> crate::Result<()> {
    use crate::dialog::authenticate::Credential;
    use crate::sip::Transport;
    use crate::transport::{tcp::TcpConnection, SipAddr, SipConnection};

    let token = CancellationToken::new();
    let (registrar, _) = udp_endpoint(&token, "registrar").await?;
    let (ua, _) = udp_endpoint(&token, "ua").await?;
    let mut incoming = registrar.incoming_transactions()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target = SipAddr {
        r#type: Some(Transport::Tcp),
        addr: listener.local_addr()?.into(),
    };
    let mut registrations = Vec::new();
    for username in ["alice", "bob"] {
        let connection = SipConnection::Tcp(TcpConnection::connect(&target, None).await?);
        ua.inner.transport_layer.add_connection(connection.clone());
        let (stream, _) = listener.accept().await?;
        registrar
            .inner
            .transport_layer
            .add_connection(TcpConnection::from_stream(stream, target.clone(), None)?.into());
        let mut registration = Registration::new(
            ua.inner.clone(),
            Some(Credential {
                username: username.into(),
                password: "secret".into(),
                ..Default::default()
            }),
        );
        registration.connection = Some(connection);
        registrations.push(registration);
    }

    let server = Uri::try_from("sip:registrar.invalid")?;
    let challenge = r#"Digest realm="registrar.invalid", nonce="abc""#;
    for (mut registration, status) in registrations.into_iter().zip([
        StatusCode::Unauthorized,
        StatusCode::ProxyAuthenticationRequired,
    ]) {
        let local = registration.connection.as_ref().unwrap().get_addr().clone();
        let respond = async {
            for retry in [false, true] {
                let mut tx = incoming.recv().await.unwrap();
                assert_eq!(tx.original.method, Method::Register);
                assert_eq!(
                    tx.connection.as_ref().unwrap().get_remote_addr(),
                    Some(&local)
                );
                let via = tx.original.via_header()?.typed()?;
                assert_eq!(via.transport, Transport::Tcp);
                assert_eq!(via.uri.host_with_port, local.addr);
                if retry {
                    tx.reply(StatusCode::OK).await?;
                } else {
                    let header = match status {
                        StatusCode::Unauthorized => WwwAuthenticate::new(challenge).into(),
                        _ => ProxyAuthenticate::new(challenge).into(),
                    };
                    tx.reply_with(status.clone(), vec![header], None).await?;
                }
            }
            Ok::<_, crate::Error>(())
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(registration.register(server.clone(), None), respond)
        })
        .await
        .expect("REGISTER and retry")?;
        assert_eq!(response.status_code, StatusCode::OK);
    }
    token.cancel();
    Ok(())
}
