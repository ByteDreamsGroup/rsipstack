//! RFC 4475 in section order. ServerAnswer checks only that the request
//! parses as a request. No server replies are exercised here.
use rsipstack::{
    sip::{
        param::OtherParam, parse_uri, parser::parse_message, Error, HeadersExt, Method, Param,
        Request, Scheme, SipMessage, StatusCode, ToTypedHeader,
    },
    transaction::key::{TransactionKey, TransactionRole},
};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("tests/fixtures/rfc4475/{name}.dat")).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Parse,
    Reject(&'static str),
    ServerAnswer,
    LegacyKey,
    BranchKey,
    RouteHeader,
    MissingRoute,
    Unspecified,
}

#[test]
fn rfc4475_messages() -> Result<(), Error> {
    use Outcome::*;

    // (file stem, RFC outcome, current exception). Use a permitted outcome
    // where the RFC allows either rejection or lenient processing.
    let cases = [
        // 3.1.1 Valid messages
        ("wsinv", Parse, None),
        ("intmeth", Parse, Some(Reject("quoted-pair"))), // Escaped BEL is refused.
        ("esc01", Parse, None),
        ("escnull", Parse, None),
        ("esc02", Parse, None),
        ("lwsdisp", Parse, None),
        ("longreq", Parse, None),
        ("dblreq", Parse, None),
        ("semiuri", Parse, None),
        ("transports", Parse, None),
        ("mpart01", Parse, None),
        ("unreason", Parse, None),
        ("noreason", Parse, None),
        // 3.1.2 Invalid messages
        ("badinv01", Reject("Via: empty entry"), None), // 400
        ("clerr", Reject("truncated body"), None),      // 400 over UDP
        ("ncl", Reject("invalid Content-Length"), None), // UDP error, close stream
        ("scalar02", Reject("CSeq: invalid seq"), None), // 400
        ("scalarlg", Reject("CSeq: invalid seq"), None), // discard response
        ("quotbal", Reject("unclosed quote"), None),
        ("ltgtruri", Reject("invalid Request-URI"), None),
        // The embedded space leaves "lr SIP/2.0" in the version field.
        ("lwsruri", Reject("Request-Line: unsupported version"), None),
        ("lwsstart", Reject("invalid Request-URI"), None), // Extra SP leaves the URI empty.
        ("trws", Reject("Request-Line: unsupported version"), None),
        ("escruri", Reject("invalid Request-URI"), None),
        ("baddate", Parse, None), // An unused Date may be ignored.
        ("regbadct", Reject("unbracketed Contact URI"), None),
        ("badaspec", Reject("invalid URI in <>"), None),
        ("baddn", Reject("invalid display name"), None),
        ("badvers", Reject("Request-Line: unsupported version"), None), // 505
        ("mismatch01", Reject("CSeq method"), None),                    // 400
        ("mismatch02", Reject("CSeq method"), None),                    // 501 or 400
        ("bigcode", Reject("Status-Line: invalid code"), None),
        // 3.2 Transaction semantics
        ("badbranch", LegacyKey, Some(BranchKey)), // 400 or legacy key. Bare cookie passes the prefix check.
        // 3.3 Application semantics
        ("insuf", ServerAnswer, None), // Ideally 400
        ("unkscm", Parse, None),       // Parse, then 416
        ("novelsc", Parse, Some(Reject("invalid host: //"))), // 416/404. Host includes // from soap.beep.
        ("unksm2", Parse, Some(Reject("invalid host: //"))), // Registrar 400. HTTP From host includes //.
        ("bext01", ServerAnswer, None),                      // 420 with Unsupported
        ("invut", Parse, None),                              // Parse, then endpoint 415
        ("regaut01", Parse, None), // Parse, then challenge or ignore credentials
        ("multi01", ServerAnswer, None), // 400
        ("mcl01", Reject("duplicate Content-Length"), None),
        ("bcast", Parse, None),  // discard after parsing
        ("zeromf", Parse, None), // proxy 483, endpoint processes normally
        ("cparam01", Parse, None),
        ("cparam02", Parse, None),
        ("regescrt", RouteHeader, Some(MissingRoute)), // Typed Contact clears URI headers.
        ("sdp01", ServerAnswer, None),                 // 406 or 400
        // 3.4 Backward compatibility
        ("inv2543", LegacyKey, None),
        ("test", Unspecified, Some(Reject("missing version"))), // Appendix A only.
    ];

    for (name, rfc, exception) in cases {
        let mut bytes = fixture(name);
        if name == "baddn" {
            // The archive lacks the final blank line of this message.
            assert!(matches!(parse_message(&bytes),
                Err(Error::ParseError(e)) if e.contains("separator")));
            bytes.extend_from_slice(b"\r\n");
        }
        let expected = exception.unwrap_or(rfc);
        let result = parse_message(&bytes);
        if let Reject(part) = expected {
            assert!(
                matches!(&result, Err(Error::ParseError(e)) if e.contains(part)),
                "{name}: expected {part}, got {result:?}"
            );
            continue;
        }
        let msg = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        match msg {
            SipMessage::Request(req) => check_request(name, req, expected, &bytes)?,
            SipMessage::Response(resp) => match name {
                "unreason" => {
                    assert_eq!(resp.status_code, StatusCode::OK);
                    let line = bytes.split(|&b| b == b'\r').next().unwrap();
                    assert_eq!(
                        resp.wire_reason.unwrap().as_bytes(),
                        &line[b"SIP/2.0 200 ".len()..]
                    );
                }
                "noreason" => {
                    assert_eq!(resp.status_code, StatusCode::Trying);
                    assert!(resp.wire_reason.is_none());
                }
                "bcast" => assert!(resp.has_multiple_vias()),
                _ => panic!("{name}: expected request"),
            },
        }
    }
    Ok(())
}

fn check_request(
    name: &str,
    mut req: Request,
    expected: Outcome,
    bytes: &[u8],
) -> Result<(), Error> {
    use Outcome::*;

    if matches!(expected, ServerAnswer) {
        return Ok(());
    }
    if matches!(name, "mpart01" | "inv2543" | "invut") {
        let start = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(req.body, &bytes[start..], "{name}");
    }
    let has = |field: &str, value: &str| {
        req.headers
            .iter()
            .any(|h| h.name() == field && h.value().contains(value))
    };
    let unknown = Param::Other(OtherParam::new("unknownparam"), None);
    match name {
        "wsinv" => {
            assert_eq!(req.cseq_header()?.seq()?, 9);
            assert_eq!(req.uri.params, [unknown]);
            assert!(has("UnknownHeaderWithUnusualValue", ";;,,;;,;"));
        }
        "esc01" | "escnull" | "esc02" | "semiuri" => (), // Checked below.
        "lwsdisp" => assert_eq!(
            req.from_header()?.typed()?.display_name.as_deref(),
            Some("caller")
        ),
        "longreq" => assert_eq!(req.call_id_header()?.value().len(), 141),
        "dblreq" => {
            assert_eq!(req.method, Method::Register);
            assert!(req.body.is_empty());
        }
        "transports" => assert!(has("Via", "SIP/2.0/UNKNOWN ")),
        "mpart01" | "invut" => assert!(!req.body.is_empty()),
        "baddate" => assert!(has("Date", " EST")),
        "badbranch" | "inv2543" => {
            // Only legacy matching includes the Call-ID.
            let key = |r: &_| TransactionKey::from_request(r, TransactionRole::Server).unwrap();
            let original = key(&req);
            *req.call_id_header_mut()? = "other".into();
            assert_eq!(
                original == key(&req),
                matches!(expected, BranchKey),
                "{name}"
            );
        }
        "unkscm" => assert!(matches!(req.uri.scheme, Some(Scheme::Other(_)))),
        "regaut01" => assert_eq!(
            req.authorization_header().unwrap().value(),
            "NoOneKnowsThisScheme opaque-data=here"
        ),
        "zeromf" => assert_eq!(req.max_forwards_header()?.typed()?.hops, 0),
        "cparam01" | "cparam02" | "regescrt" => {
            let contacts = req.typed_contact_headers()?;
            let [contact] = contacts.as_slice() else {
                panic!("{name}: expected one Contact")
            };
            let param = std::slice::from_ref(&unknown);
            assert_eq!(contact.params, if name == "cparam01" { param } else { &[] });
            assert_eq!(
                contact.uri.params,
                if name == "cparam02" { param } else { &[] }
            );
            let route = [("Route".into(), "%3Csip:sip.example.com%3E".into())];
            if name == "regescrt" {
                assert_eq!(parse_uri(req.contact_header()?.value())?.headers, route);
            }
            if matches!(expected, RouteHeader) {
                assert_eq!(contact.uri.headers, route);
            } else {
                assert!(contact.uri.headers.is_empty());
            }
        }
        _ => panic!("{name}: unexpected request"),
    }
    Ok(())
}

#[test]
fn rfc4475_escaping() -> Result<(), Error> {
    // URI users retain their wire escapes. Other fields treat % literally.
    let request = |name| Request::try_from(fixture(name));
    let req = request("esc01")?;
    assert_eq!(req.uri.user(), Some("sips%3Auser%40example.com"));
    let contacts = req.typed_contact_headers()?;
    assert!(
        matches!(&contacts[0].uri.params[1], Param::Other(k, Some(v))
        if k.value() == "n%61me" && v.value() == "v%61lue%25%34%31")
    );

    let req = request("semiuri")?;
    assert_eq!(req.uri.user(), Some("user;par=u%40example.net"));

    let req = request("escnull")?;
    let user = Some("null-%00-null");
    assert_eq!(req.to_header()?.typed()?.uri.user(), user);
    assert_eq!(req.from_header()?.typed()?.uri.user(), user);
    let contacts = req.typed_contact_headers()?;
    assert_eq!(contacts.len(), 2);
    assert_eq!(contacts[0].uri.user(), Some("%00"));
    assert_eq!(contacts[1].uri.user(), Some("%00%00"));

    let req = request("esc02")?;
    assert_eq!(req.method, Method::Other("RE%47IST%45R".into()));
    let display = Some("%Z%45".to_owned());
    assert_eq!(req.to_header()?.typed()?.display_name, display);
    assert_eq!(req.from_header()?.typed()?.display_name, display);
    let contacts = req.typed_contact_headers()?;
    assert_eq!(contacts.len(), 2);
    assert_eq!(contacts[0].uri.user(), Some("alias1"));
    assert_eq!(contacts[1].uri.user(), Some("alias3"));
    Ok(())
}
