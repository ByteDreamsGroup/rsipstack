//! RFC 4475 in section order. Check the parser and, where relevant, the
//! transaction key and typed Contact. Reply codes describe server behavior
//! beyond this test. A parser error alone does not imply a reply was sent.
use rsipstack::{
    sip::{parser::parse_message, HeadersExt, Method, SipMessage},
    transaction::key::{TransactionKey, TransactionRole},
};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Parse,
    Reject,
    LegacyKey,
    BranchKey,
    ContactParam,
    UriParam,
    RouteHeader,
    Unspecified,
}

#[test]
fn rfc4475_messages() {
    use Outcome::*;

    // (file stem, RFC outcome, current exception). Use a permitted outcome
    // where the RFC allows either rejection or lenient processing.
    let cases = [
        // 3.1.1 Valid messages
        ("wsinv", Parse, None),
        ("intmeth", Parse, Some(Reject)), // Quoted-pair decoding rejects escaped BEL.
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
        ("badinv01", Reject, None), // 400
        ("clerr", Reject, None),    // 400 over UDP
        ("ncl", Reject, None),      // UDP error, close stream
        ("scalar02", Reject, None), // 400
        ("scalarlg", Reject, None), // discard response
        ("quotbal", Reject, None),  // 400
        ("ltgtruri", Reject, None),
        ("lwsruri", Reject, None),
        ("lwsstart", Reject, None),
        ("trws", Reject, None),
        ("escruri", Reject, None),
        ("baddate", Parse, None), // An unused Date may be ignored.
        ("regbadct", Reject, None),
        ("badaspec", Reject, None),
        ("baddn", Reject, None),   // Archive also lacks the final blank line.
        ("badvers", Reject, None), // 505
        ("mismatch01", Reject, None), // 400
        ("mismatch02", Reject, None), // 501 or 400
        ("bigcode", Reject, None), // discard response
        // 3.2 Transaction semantics
        ("badbranch", LegacyKey, Some(BranchKey)), // 400 or legacy key. Bare cookie passes the prefix check.
        // 3.3 Application semantics
        ("insuf", Reject, Some(Parse)), // Ideally 400. Missing To, From and Call-ID go unchecked.
        ("unkscm", Parse, None),        // 416
        ("novelsc", Parse, Some(Reject)), // 416 or 404. The host parser sees the soap.beep URI's //.
        ("unksm2", Parse, Some(Reject)), // Registrar 400. The From host includes the HTTP URI's //.
        ("bext01", Parse, None),         // 420 with Unsupported
        ("invut", Parse, None),          // endpoint 415
        ("regaut01", Parse, None),       // registrar challenges with 401 or ignores credentials
        ("multi01", Reject, Some(Parse)), // 400. Singleton headers are checked individually.
        ("mcl01", Reject, None),         // UDP error, close stream
        ("bcast", Parse, None),          // discard after parsing
        ("zeromf", Parse, None),         // proxy 483, endpoint processes normally
        ("cparam01", ContactParam, None),
        ("cparam02", UriParam, None),
        ("regescrt", RouteHeader, Some(Parse)), // Typed Contact clears URI headers.
        ("sdp01", Parse, None),                 // 406 or 400
        // 3.4 Backward compatibility
        ("inv2543", LegacyKey, None),
        ("test", Unspecified, Some(Reject)), // Appendix A only. No SIP version.
    ];

    for (name, rfc, exception) in cases {
        let bytes = std::fs::read(format!("tests/fixtures/rfc4475/{name}.dat")).unwrap();
        let actual = match parse_message(&bytes) {
            Err(_) => Reject,
            Ok(SipMessage::Request(mut req)) if matches!(rfc, LegacyKey) => {
                // Only legacy matching includes the Call-ID.
                let key = |r: &_| TransactionKey::from_request(r, TransactionRole::Server).unwrap();
                let original = key(&req);
                *req.call_id_header_mut().unwrap() = "other".into();
                if original == key(&req) {
                    BranchKey
                } else {
                    LegacyKey
                }
            }
            Ok(SipMessage::Request(req))
                if matches!(rfc, ContactParam | UriParam | RouteHeader) =>
            {
                let contacts = req.typed_contact_headers().unwrap();
                let [contact] = contacts.as_slice() else {
                    panic!("{name}: expected one Contact")
                };
                match (
                    &contact.params[..],
                    &contact.uri.params[..],
                    &contact.uri.headers[..],
                ) {
                    ([p], [], []) if p.to_string() == ";unknownparam" => ContactParam,
                    ([], [p], []) if p.to_string() == ";unknownparam" => UriParam,
                    ([], [], [(key, _)]) if key.eq_ignore_ascii_case("Route") => RouteHeader,
                    ([], [], []) => Parse,
                    _ => panic!("{name}: unexpected Contact {contact:?}"),
                }
            }
            Ok(SipMessage::Request(req)) if name == "dblreq" => {
                assert_eq!(req.method, Method::Register);
                assert!(req.body.is_empty());
                Parse
            }
            Ok(_) => Parse,
        };
        assert_eq!(
            &actual,
            exception.as_ref().unwrap_or(&rfc),
            "{name}: RFC 4475 {rfc:?}"
        );
    }
}
