//! Each ringing phone has its own early dialog (RFC 3261 §13.2.2.1).
use super::test_forked_2xx_bye::Call;
use crate::dialog::dialog::DialogState;
use crate::sip::{headers::SessionId, Header, HeadersExt, Method, Request, Response, StatusCode};
use futures::FutureExt;

const OURS: &str = "11111111111111111111111111111111";
const T: &str = "22222222222222222222222222222222";
const U: &str = "33333333333333333333333333333333";
const X: &str = "44444444444444444444444444444444";
const ROUTE: &str = "<sip:127.0.0.1:5070;lr>";

fn session(uuid: &str) -> Header {
    Header::SessionId(SessionId::from_pair(uuid, OURS).unwrap())
}

fn contact(user: &str) -> Header {
    Header::Contact(format!("<sip:{user}@127.0.0.1:5060>").into())
}

fn peer(request: &Request) -> Option<String> {
    request.session_id_header().unwrap().remote_uuid()
}

impl Call {
    async fn with_uuid() -> crate::Result<Self> {
        Call::start(false, true, Some(OURS.into())).await
    }

    fn ringing(&self, tag: &str, uuid: &str, user: &str, reliable: bool) -> Response {
        let mut resp = if reliable {
            self.reliable(tag)
        } else {
            self.answer(StatusCode::Ringing, tag)
        };
        resp.headers.push(session(uuid));
        resp.headers.unique_push(contact(user));
        resp
    }

    async fn accept_update(&mut self, tag: &str, switch: bool) -> crate::Result<()> {
        let (mut tx, _out) = self.incoming(Method::Update, tag, 2).await;
        tx.original.headers.unique_push(contact("b"));
        tx.original.headers.unique_push(session(X));
        let mut dialog = self.layer.match_dialog(&tx).unwrap();
        let mut update = core::pin::pin!(dialog.handle(&mut tx));
        assert!(update.as_mut().now_or_never().is_none());
        if switch {
            self.progress(self.ringing(";tag=u", U, "u", false)).await;
        }
        self.reply_event().await;
        update.await
    }

    async fn answer_update(&mut self, switch: bool, target: Header) -> crate::Result<()> {
        let dialog = self.dialog.clone();
        let mut update = core::pin::pin!(dialog.update(None, None));
        assert!(update.as_mut().now_or_never().is_none());
        let request = self.sent(Method::Update).await;
        let mut ok = self
            .layer
            .endpoint
            .make_response(&request, StatusCode::OK, None);
        if switch {
            self.progress(self.ringing(";tag=u", U, "u", false)).await;
        }
        ok.headers.unique_push(target);
        ok.headers.push(session(X));
        self.deliver(ok).await;
        update.as_mut().now_or_never().unwrap()?;
        Ok(())
    }

    async fn return_to_first_phone(&mut self) -> crate::Result<()> {
        let current = self.next_update()?;
        assert_eq!(current.to_header()?.tag()?.unwrap().value(), "u");
        assert_eq!(current.uri.user(), Some("u"));
        assert_eq!(peer(&current).as_deref(), Some(U));

        let mut back = self.answer(StatusCode::Ringing, ";tag=t");
        back.headers.unique_push(contact("a"));
        self.progress(back).await;
        Ok(())
    }

    fn next_update(&self) -> crate::Result<Request> {
        Ok(self
            .dialog
            .inner
            .make_request(Method::Update, None, None, None, None, None)?
            .0)
    }

    fn early_events(&mut self) -> usize {
        std::iter::from_fn(|| self.states.try_recv().ok())
            .filter(|s| matches!(s, DialogState::Early(..)))
            .count()
    }
}

#[tokio::test]
async fn refused_answers_do_not_replace_the_peer_uuid() -> crate::Result<()> {
    for faulty in [false, true] {
        let mut call = Call::with_uuid().await?;
        let mut first = call.answer(StatusCode::SessionProgress, ";tag=t");
        first.headers.push(session(T));
        call.progress(first).await;
        if faulty {
            call.progress(call.ringing(";tag=u;tag=v", U, "u", false))
                .await;
            assert_eq!(call.early_events(), 2);
        } else {
            let mut ok = call.answer(StatusCode::OK, ";tag=u");
            ok.headers.retain(|h| !matches!(h, Header::Contact(_)));
            ok.headers.push(session(U));
            call.deliver(ok).await;
            assert!(call.pending.as_mut().now_or_never().unwrap().is_err());
        }
        assert_eq!(
            call.dialog
                .inner
                .session_id_state()
                .unwrap()
                .remote
                .as_deref(),
            Some(T)
        );
    }
    Ok(())
}

#[tokio::test]
async fn untagged_progress_updates_the_known_phone() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    call.progress(call.ringing(";tag=t", T, "t", false)).await;
    call.progress(call.ringing("", X, "x", true)).await;
    let prack = call.sent(Method::PRack).await;
    assert_eq!(prack.to_header()?.tag()?.unwrap().value(), "t");
    assert_eq!(prack.uri.user(), Some("x"));
    assert_eq!(peer(&prack).as_deref(), Some(X));
    Ok(())
}

#[tokio::test]
async fn update_reads_uuid_before_building_via() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    call.progress(call.ringing(";tag=t", T, "t", false)).await;
    let mut progress = call.answer(StatusCode::SessionProgress, ";tag=u");
    progress.headers.push(session(U));
    call.deliver(progress).await;
    let (update, _) = call.dialog.inner.make_request_with_vias(
        Method::Update,
        None,
        |_, _| {
            assert!(call.pending.as_mut().now_or_never().is_none());
            Ok(vec![])
        },
        None,
        None,
    )?;
    assert_eq!(update.to_header()?.tag()?.unwrap().value(), "t");
    assert_eq!(peer(&update).as_deref(), Some(T));
    assert_eq!(call.dialog.id().remote_tag, "u");
    assert_eq!(peer(&call.next_update()?).as_deref(), Some(U));
    Ok(())
}

#[tokio::test]
async fn progress_learns_the_target_before_waiting_for_prack() -> crate::Result<()> {
    for incoming in [false, true] {
        let mut call = Call::with_uuid().await?;
        call.progress(call.ringing(";tag=t", T, "t", false)).await;
        let dialog = call.dialog.clone();
        let guard = dialog.inner.outgoing.lock().await;
        let mut update = core::pin::pin!(dialog.update(None, None));
        if !incoming {
            assert!(update.as_mut().now_or_never().is_none());
        }
        let mut resp = call.ringing(";tag=u", U, "u", true);
        resp.headers.push(Header::RecordRoute(ROUTE.into()));
        call.progress(resp).await;
        if incoming {
            call.accept_update(";tag=u", false).await?;
        }
        drop(guard);
        if incoming {
            assert!(call.pending.as_mut().now_or_never().is_none());
            let prack = call.sent(Method::PRack).await;
            assert_eq!(prack.uri.user(), Some("b"));
            assert_eq!(peer(&prack).as_deref(), Some(X));
        } else {
            assert!(update.as_mut().now_or_never().is_none());
            let req = call.sent(Method::Update).await;
            assert_eq!(req.to_header()?.tag()?.unwrap().value(), "u");
            assert_eq!(req.uri.user(), Some("u"));
            assert_eq!(req.route_header().unwrap().value(), ROUTE);
            assert_eq!(peer(&req).as_deref(), Some(U));
        }
    }
    Ok(())
}

#[tokio::test]
async fn returning_phone_keeps_its_refresh_and_prack() -> crate::Result<()> {
    for reliable in [false, true] {
        let mut call = Call::with_uuid().await?;
        let mut first = call.ringing(";tag=t", T, "a", reliable);
        first.headers.push(Header::RecordRoute(ROUTE.into()));
        call.progress(first.clone()).await;
        assert_eq!(call.dialog.snapshot().remote_uri.user(), Some("a"));
        let original = if reliable {
            let prack = call.sent(Method::PRack).await;
            call.deliver(
                call.layer
                    .endpoint
                    .make_response(&prack, StatusCode::OK, None),
            )
            .await;
            tokio::task::yield_now().await;
            call.answer_update(false, contact("b")).await?;
            Some(prack)
        } else {
            call.accept_update(";tag=t", false).await?;
            None
        };
        call.progress(call.ringing(";tag=u", U, "u", false)).await;
        if let Some(original) = original {
            let seq = call.dialog.inner.get_local_seq();
            call.early_events();
            call.progress(first).await;
            assert_eq!(call.sent(Method::PRack).await, original);
            assert_eq!(call.dialog.inner.get_local_seq(), seq);
            assert_eq!(call.dialog.id().remote_tag, "u");
            assert_eq!(call.early_events(), 0);
        }
        let mut back = call.answer(StatusCode::Ringing, ";tag=t");
        back.headers.unique_push(contact("a"));
        call.progress(back).await;
        let req = call.next_update()?;
        assert_eq!(req.uri.user(), Some("b"));
        assert_eq!(req.route_header().unwrap().value(), ROUTE);
        assert_eq!(peer(&req).as_deref(), Some(X));
    }
    Ok(())
}

#[tokio::test]
async fn new_phone_starts_with_the_invite_target_and_uuid() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    let initial = call.dialog.snapshot().remote_uri;
    call.progress(call.ringing(";tag=t", T, "a", false)).await;
    assert_eq!(call.dialog.snapshot().remote_uri.user(), Some("a"));
    let mut other = call.answer(StatusCode::Ringing, ";tag=u");
    other.headers.retain(|h| !matches!(h, Header::Contact(_)));
    call.progress(other).await;
    let req = call.next_update()?;
    assert_eq!(req.uri, initial);
    assert_eq!(peer(&req), None);
    Ok(())
}

#[tokio::test]
async fn reliable_progress_requires_the_next_rseq() -> crate::Result<()> {
    for start in [1u32, 0x7fff_ffff] {
        let mut call = Call::new().await?;
        for (n, admitted) in [(0, true), (2, false), (1, true), (2, true)] {
            let mut resp = call.reliable(";tag=t");
            resp.headers
                .unique_push(Header::RSeq((start + n).to_string().into()));
            call.progress(resp).await;
            assert_eq!(call.early_events(), usize::from(admitted));
            if admitted {
                let prack = call.sent(Method::PRack).await;
                assert_eq!(prack.rack_value().unwrap().0, start + n);
            }
            assert!(call.out.is_empty());
        }
    }
    Ok(())
}

#[tokio::test]
async fn rseq_gap_does_not_select_another_phone() -> crate::Result<()> {
    let mut call = Call::new().await?;
    call.progress(call.reliable(";tag=t")).await;
    call.sent(Method::PRack).await;
    let dialog = call.dialog.clone();
    let mut update = core::pin::pin!(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    let request = call.sent(Method::Update).await;
    call.provisional(";tag=u").await;
    let mut jump = call.reliable(";tag=t");
    jump.headers.unique_push(Header::RSeq("3".into()));
    call.progress(jump).await;
    call.deliver(call.unauthorized(&request)).await;
    assert_eq!(
        update
            .as_mut()
            .now_or_never()
            .unwrap()?
            .unwrap()
            .status_code,
        StatusCode::Unauthorized
    );
    assert_eq!(dialog.id().remote_tag, "u");
    assert!(dialog.state().can_cancel());
    assert!(call.out.is_empty());
    Ok(())
}

#[tokio::test]
async fn invalid_contact_or_missing_rseq_still_rings() -> crate::Result<()> {
    for invalid in [false, true] {
        let mut call = Call::with_uuid().await?;
        let mut resp = call.ringing(";tag=t", T, "a", true);
        if invalid {
            resp.headers.unique_push(Header::Contact("*".into()));
        } else {
            resp.headers.retain(|h| !matches!(h, Header::RSeq(_)));
        }
        call.progress(resp).await;
        assert_eq!(call.early_events(), 1);
        assert!(call.out.is_empty());
        assert_eq!(call.dialog.id().remote_tag, "t");
        assert!(call.dialog.inner.remote_reliable.lock().is_none());
        assert_eq!(peer(&call.next_update()?).as_deref(), Some(T));
    }
    Ok(())
}

#[tokio::test]
async fn challenge_resets_an_untagged_early_dialog() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    let initial = call.dialog.snapshot().remote_uri;
    call.progress(call.ringing("", X, "a", true)).await;
    call.sent(Method::PRack).await;
    let mut challenge = call.answer(StatusCode::ProxyAuthenticationRequired, ";tag=proxy");
    challenge.headers.push(Header::ProxyAuthenticate(
        r#"Digest realm="example.com", nonce="nonce", algorithm=MD5"#.into(),
    ));
    call.progress(challenge).await;
    call.sent(Method::Ack).await;
    assert!(call.pending.as_mut().now_or_never().is_none());
    call.invite = call.sent(Method::Invite).await;
    assert_eq!(call.dialog.snapshot().remote_uri, initial);
    let mut ok = call.answer(StatusCode::OK, "");
    ok.headers.unique_push(contact("b"));
    call.confirm(ok).await?;
    let req = call.next_update()?;
    assert_eq!(req.uri.user(), Some("b"));
    assert_eq!(peer(&req), None);
    Ok(())
}

#[tokio::test]
async fn dropped_invite_cancels_after_reading_first_reliable_progress() -> crate::Result<()> {
    let mut call = Call::new().await?;
    let dialog = call.dialog.clone();
    let guard = dialog.inner.outgoing.lock().await;
    call.progress(call.reliable(";tag=t")).await;
    assert!(matches!(dialog.state(), DialogState::Calling(_)));
    drop(core::mem::replace(
        &mut call.pending,
        Box::pin(futures::future::pending()),
    ));
    call.sent(Method::Cancel).await;
    drop(guard);
    let prack = call.sent(Method::PRack).await;
    assert_eq!(prack.rack_value().unwrap().0, 1);
    Ok(())
}

#[tokio::test]
async fn late_update_refreshes_only_the_returning_phone() -> crate::Result<()> {
    for incoming in [true, false] {
        let mut call = Call::with_uuid().await?;
        call.progress(call.ringing(";tag=t", T, "a", false)).await;
        if incoming {
            call.accept_update(";tag=t", true).await?;
        } else {
            call.answer_update(true, contact("b")).await?;
        }
        call.return_to_first_phone().await?;
        let req = call.next_update()?;
        assert_eq!(req.uri.user(), Some("b"));
        assert_eq!(peer(&req).as_deref(), Some(X));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_update_contact_leaves_the_uuid_unchanged() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    call.progress(call.ringing(";tag=t", T, "a", false)).await;
    assert!(call
        .answer_update(false, Header::Contact("*".into()))
        .await
        .is_err());
    let req = call.next_update()?;
    assert_eq!(req.uri.user(), Some("a"));
    assert_eq!(peer(&req).as_deref(), Some(T));
    Ok(())
}

#[tokio::test]
async fn update_matched_before_the_phone_was_parked_keeps_its_uuid() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    call.progress(call.ringing(";tag=t", T, "a", false)).await;
    let (mut tx, _out) = call.incoming(Method::Update, ";tag=t", 2).await;
    tx.original.headers.unique_push(contact("b"));
    tx.original.headers.unique_push(session(X));
    let mut dialog = call.layer.match_dialog(&tx).unwrap();
    call.progress(call.ringing(";tag=u", U, "u", false)).await;
    let mut update = core::pin::pin!(dialog.handle(&mut tx));
    assert!(update.as_mut().now_or_never().is_none());
    call.return_to_first_phone().await?;
    assert_eq!(peer(&call.next_update()?).as_deref(), Some(X));
    call.reply_event().await;
    update.await?;
    let req = call.next_update()?;
    assert_eq!(req.uri.user(), Some("b"));
    assert_eq!(peer(&req).as_deref(), Some(X));
    Ok(())
}

#[tokio::test]
async fn late_update_for_a_discarded_phone_skips_contact_validation() -> crate::Result<()> {
    let mut call = Call::with_uuid().await?;
    call.progress(call.ringing(";tag=t", T, "a", false)).await;
    let dialog = call.dialog.clone();
    let mut update = core::pin::pin!(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    let request = call.sent(Method::Update).await;
    let mut answer = call.answer(StatusCode::OK, ";tag=u");
    answer.headers.push(session(U));
    call.confirm(answer).await?;
    let mut ok = call
        .layer
        .endpoint
        .make_response(&request, StatusCode::OK, None);
    ok.headers.unique_push(Header::Contact("*".into()));
    ok.headers.push(session(X));
    call.deliver(ok.clone()).await;
    assert_eq!(update.as_mut().now_or_never().unwrap()?, Some(ok));
    let req = call.next_update()?;
    assert_eq!(req.uri.user(), Some("answered"));
    assert_eq!(peer(&req).as_deref(), Some(U));
    Ok(())
}
