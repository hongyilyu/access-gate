//! Both gates against a fake Access team, through the public API.

mod support;

use access_gate::cloudflare::VerifyError;
use access_gate::{PersonGate, PersonRefusal, Refusal};
use http::header::{ORIGIN, REFERER};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::json;
use url::Url;

use support::{APP, FAMILY, Team, app, request, sign};

/// Any method but GET and HEAD.
const WRITES: [Method; 5] = [
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

fn no_token() -> PersonRefusal {
    PersonRefusal::Refused(Refusal::Cloudflare(VerifyError::NoToken))
}

#[tokio::test]
async fn the_authenticated_user_email_header_alone_is_no_login() {
    let team = Team::start().await;
    let gate = PersonGate::new(team.verifier().login(FAMILY), app());
    let mut headers = HeaderMap::new();
    headers.insert(
        "cf-access-authenticated-user-email",
        HeaderValue::from_static("someone@example.com"),
    );
    let refused = gate.admit(&Method::GET, &headers).await.unwrap_err();
    assert_eq!(refused, no_token());
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn two_assertions_are_no_login_even_when_each_verifies() {
    let team = Team::start().await;
    let gate = PersonGate::new(team.verifier().login(FAMILY), app());
    let a = sign(&team.person_claims(FAMILY, "a@example.com"));
    let b = sign(&team.person_claims(FAMILY, "b@example.com"));
    for second in [b.as_str(), a.as_str(), "not a jwt"] {
        let mut headers = request(&a, None);
        headers.append(
            "cf-access-jwt-assertion",
            HeaderValue::from_str(second).unwrap(),
        );
        let refused = gate.admit(&Method::GET, &headers).await.unwrap_err();
        assert_eq!(refused, no_token());
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(team.fetches().await, 0);
}

#[tokio::test]
async fn a_cross_origin_write_is_refused_with_403_before_any_key_fetch() {
    let team = Team::start().await;
    let gate = PersonGate::new(team.verifier().login(FAMILY), app());
    let token = sign(&team.person_claims(FAMILY, "someone@example.com"));
    for method in &WRITES {
        for origin in [Some("https://evil.example"), None] {
            let refused = gate
                .admit(method, &request(&token, origin))
                .await
                .unwrap_err();
            assert_eq!(
                refused,
                PersonRefusal::Refused(Refusal::CrossOrigin),
                "{method} {origin:?}"
            );
            assert_eq!(
                refused.status(),
                StatusCode::FORBIDDEN,
                "{method} {origin:?}"
            );
        }
    }
    assert_eq!(team.fetches().await, 0);
    // The same writes from the app's origin are admitted, and the first fetches the keys, so the
    // count of zero above is one that a fetch would have raised.
    #[cfg(debug_assertions)]
    {
        for method in &WRITES {
            let admitted = gate.admit(method, &request(&token, Some(APP))).await;
            assert!(
                matches!(admitted, Ok((_, access_gate::Admission::Write(_)))),
                "{method}"
            );
        }
        assert_eq!(team.fetches().await, 1);
    }
}

/// A request sent with no token that passes the Origin rule is refused for the token instead.
#[tokio::test]
async fn a_write_passes_the_origin_rule_only_when_every_origin_or_else_every_referer_names_the_app()
{
    let team = Team::start().await;
    let gate = PersonGate::new(team.verifier().login(FAMILY), app());
    let cross_origin = PersonRefusal::Refused(Refusal::CrossOrigin);
    for (sent, expected) in [
        (vec![(REFERER, "https://app.test/log")], no_token()),
        (vec![(REFERER, "https://evil.example/")], cross_origin),
        (
            vec![(ORIGIN, APP), (ORIGIN, "https://evil.example")],
            cross_origin,
        ),
        (
            vec![(ORIGIN, APP), (REFERER, "https://evil.example/")],
            no_token(),
        ),
    ] {
        let mut headers = HeaderMap::new();
        for (name, value) in sent.iter().cloned() {
            headers.append(name, HeaderValue::from_static(value));
        }
        let refused = gate.admit(&Method::POST, &headers).await.unwrap_err();
        assert_eq!(refused, expected, "{sent:?}");
    }
    // GET and HEAD are reads, which the Origin rule does not cover.
    let mut elsewhere = HeaderMap::new();
    elsewhere.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
    for method in [Method::GET, Method::HEAD] {
        let refused = gate.admit(&method, &elsewhere).await.unwrap_err();
        assert_eq!(refused, no_token(), "{method}");
    }
    assert_eq!(team.fetches().await, 0);
}

/// axum keeps a gate in `Arc` state and awaits `admit` in middleware, on any thread.
#[test]
fn a_person_gate_is_shared_across_threads_and_its_admit_sent_between_them() {
    fn shared<T: Send + Sync>(_: &T) {}
    fn sent<F: Send>(_: &F) {}
    let url = Url::parse("https://team.test/").unwrap();
    let team = access_gate::cloudflare::Team::new(&url, |_| {}).unwrap();
    let gate = PersonGate::new(team.login(FAMILY), app());
    shared(&gate);
    let headers = HeaderMap::new();
    sent(&gate.admit(&Method::GET, &headers));
}

/// Keys that cannot be fetched are the team's fault, so the answer is 503. spotter's page signs in
/// again on a 401, which would not help.
#[tokio::test]
async fn a_person_gate_whose_keys_cannot_be_fetched_answers_503() {
    let unreachable = Url::parse("https://127.0.0.1:1/").unwrap();
    let team = access_gate::cloudflare::Team::new(&unreachable, |_| {}).unwrap();
    let gate = PersonGate::new(team.login(FAMILY), app());
    let token = sign(&json!({ "email": "someone@example.com" }));
    let refused = gate
        .admit(&Method::GET, &request(&token, None))
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            PersonRefusal::Refused(Refusal::Cloudflare(VerifyError::Keys(_)))
        ),
        "{refused:?}"
    );
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Tests that verify a token. Each needs a key fetch from the fake team over plain http, and only
/// a debug build of access-gate fetches over plain http.
#[cfg(debug_assertions)]
mod verified {
    use access_gate::cloudflare::{Check, TokenError, VerifyError};
    use access_gate::{AdminGate, Admission, Auth, PersonGate, PersonRefusal, Refusal};
    use http::{HeaderValue, Method, StatusCode};
    use serde_json::{Value, json};

    use crate::support::{APP, FAMILY, Team, app, now, request, sign, with_payload};

    /// The admin application, which an `AdminGate` admits logins to.
    const ADMIN: &str = "test-admin-application-aud";

    /// `claims` with `email` set to `email`, or with no `email` key for `None`.
    fn with_email(mut claims: Value, email: Option<&Value>) -> Value {
        match email {
            Some(email) => claims["email"] = email.clone(),
            None => drop(claims.as_object_mut().unwrap().remove("email")),
        }
        claims
    }

    fn family(team: &Team) -> PersonGate {
        PersonGate::new(team.verifier().login(FAMILY), app())
    }

    fn invalid(check: Check) -> PersonRefusal {
        PersonRefusal::Refused(Refusal::Cloudflare(VerifyError::Token(
            TokenError::Invalid(check),
        )))
    }

    #[tokio::test]
    async fn a_verified_login_is_the_person_its_email_names_with_ascii_letters_lowercased() {
        let team = Team::start().await;
        let gate = family(&team);
        let mom = sign(&team.person_claims(FAMILY, "Mom@Example.com"));
        let (person, admission) = gate
            .admit(&Method::GET, &request(&mom, None))
            .await
            .unwrap();
        assert_eq!(person.email(), "mom@example.com");
        assert!(matches!(admission, Admission::Read));

        let write = gate.admit(&Method::POST, &request(&mom, Some(APP))).await;
        let (again, admission) = write.unwrap();
        assert_eq!(again, person);
        assert!(matches!(admission, Admission::Write(_)));

        // HEAD is a read, so another origin does not stop it.
        let head = gate
            .admit(&Method::HEAD, &request(&mom, Some("https://evil.example")))
            .await;
        let (again, admission) = head.unwrap();
        assert_eq!(again, person);
        assert!(matches!(admission, Admission::Read));

        for email in ["mom@example.com", "MOM@EXAMPLE.COM", "mOm@eXaMpLe.CoM"] {
            let token = sign(&team.person_claims(FAMILY, email));
            let (same, _) = gate
                .admit(&Method::GET, &request(&token, None))
                .await
                .unwrap();
            assert_eq!(same, person, "{email:?}");
        }

        // Only ASCII letters fold. Whitespace stays, and so does every letter past ASCII.
        for (email, kept) in [
            (" Mom@Example.com", " mom@example.com"),
            ("Mom@Example.com ", "mom@example.com "),
            ("\tMom@Example.com\n", "\tmom@example.com\n"),
            ("Zoë@Example.com", "zoë@example.com"),
            ("ZOË@Example.com", "zoË@example.com"),
            ("\u{212A}id@example.com", "\u{212A}id@example.com"),
        ] {
            let token = sign(&team.person_claims(FAMILY, email));
            let (other, _) = gate
                .admit(&Method::GET, &request(&token, None))
                .await
                .unwrap();
            assert_eq!(other.email(), kept, "{email:?}");
            assert_ne!(other, person, "{email:?}");
        }
    }

    #[tokio::test]
    async fn the_email_comes_from_the_token_never_from_the_authenticated_user_email_header() {
        let team = Team::start().await;
        let gate = family(&team);
        let mut headers = request(&sign(&team.person_claims(FAMILY, "a@example.com")), None);
        headers.insert(
            "cf-access-authenticated-user-email",
            HeaderValue::from_static("b@example.com"),
        );
        let (person, _) = gate.admit(&Method::GET, &headers).await.unwrap();
        assert_eq!(person.email(), "a@example.com");
    }

    #[tokio::test]
    async fn a_token_whose_email_was_changed_after_signing_is_refused() {
        let team = Team::start().await;
        let gate = family(&team);
        let signed = sign(&team.person_claims(FAMILY, "a@example.com"));
        let forged = with_payload(&signed, &team.person_claims(FAMILY, "b@example.com"));
        let refused = gate
            .admit(&Method::GET, &request(&forged, None))
            .await
            .unwrap_err();
        assert_eq!(refused, invalid(Check::Signature));
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_verified_login_with_no_usable_email_is_refused_with_403() {
        let team = Team::start().await;
        let gate = family(&team);
        for email in [
            None,
            Some(json!(null)),
            Some(json!(7)),
            Some(json!("")),
            Some(json!({ "address": "someone@example.com" })),
            Some(json!(["someone@example.com"])),
        ] {
            let claims = with_email(team.person_claims(FAMILY, "x@example.com"), email.as_ref());
            let mut headers = request(&sign(&claims), None);
            // The header names someone, and is still not read.
            headers.insert(
                "cf-access-authenticated-user-email",
                HeaderValue::from_static("someone@example.com"),
            );
            let refused = gate.admit(&Method::GET, &headers).await.unwrap_err();
            assert_eq!(refused, PersonRefusal::NoEmail, "{email:?}");
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{email:?}");
        }
    }

    /// A service token's claims, as Access issues them: `common_name` the client ID, `sub`
    /// empty, no `email`, and no `nbf`.
    #[tokio::test]
    async fn a_service_token_is_never_a_person_even_one_with_an_email() {
        let team = Team::start().await;
        let gate = family(&team);
        let now = now();
        let service = json!({
            "type": "app",
            "aud": [FAMILY],
            "exp": now + 3600,
            "iss": team.issuer(),
            "common_name": "e367826f93b8d71185e03fe518aff3b4.access",
            "iat": now,
            "sub": "",
        });
        for email in [None, Some(json!("someone@example.com"))] {
            let token = sign(&with_email(service.clone(), email.as_ref()));
            let refused = gate
                .admit(&Method::GET, &request(&token, None))
                .await
                .unwrap_err();
            assert_eq!(refused, invalid(Check::MissingClaim), "{email:?}");
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{email:?}");
        }
    }

    #[tokio::test]
    async fn a_token_is_refused_by_the_check_it_failed_whatever_its_email() {
        let team = Team::start().await;
        let gate = family(&team);
        let now = now();
        let login = || team.person_claims(FAMILY, "someone@example.com");
        let mut expired = with_email(login(), None);
        expired["exp"] = json!(now - 3600);
        expired["nbf"] = json!(now - 7200);
        let mut elsewhere = with_email(login(), Some(&json!(7)));
        elsewhere["aud"] = json!(["another-application-aud"]);
        let mut early = with_email(login(), Some(&json!(null)));
        early["nbf"] = json!(now + 3600);
        early["exp"] = json!(now + 7200);
        let mut forged = with_email(login(), Some(&json!({})));
        forged["iss"] = json!("https://another-team.cloudflareaccess.com");
        for (claims, check) in [
            (expired, Check::Expired),
            (elsewhere, Check::Audience),
            (early, Check::Immature),
            (forged, Check::Issuer),
        ] {
            let refused = gate
                .admit(&Method::GET, &request(&sign(&claims), None))
                .await
                .unwrap_err();
            assert_eq!(refused, invalid(check), "{check:?}");
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{check:?}");
        }
    }

    /// The one exception `PersonGate`'s docs name, which holds only once the signature does.
    #[tokio::test]
    async fn an_email_serde_json_cannot_read_is_malformed_after_the_signature_check() {
        let team = Team::start().await;
        let gate = family(&team);
        let lone_surrogate = |mut claims: Value| {
            claims["email"] = json!("EMAIL");
            claims.to_string().replace(r#""EMAIL""#, r#""\ud800""#)
        };
        let mut expired = team.person_claims(FAMILY, "a@example.com");
        expired["exp"] = json!(now() - 3600);
        expired["nbf"] = json!(now() - 7200);
        let malformed = PersonRefusal::Refused(Refusal::Cloudflare(VerifyError::Token(
            TokenError::Malformed,
        )));
        let signed = sign(&lone_surrogate(expired));
        let refused = gate
            .admit(&Method::GET, &request(&signed, None))
            .await
            .unwrap_err();
        assert_eq!(refused, malformed);
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let genuine = sign(&team.person_claims(FAMILY, "a@example.com"));
        let unsigned = lone_surrogate(team.person_claims(FAMILY, "a@example.com"));
        let forged = with_payload(&genuine, &unsigned);
        let refused = gate
            .admit(&Method::GET, &request(&forged, None))
            .await
            .unwrap_err();
        assert_eq!(refused, invalid(Check::Signature));
    }

    /// cameo's and notion-rss's tests pin this: the Allow policy decides who gets in, and the
    /// admin gate reads no email.
    #[tokio::test]
    async fn the_admin_gate_admits_a_verified_login_whatever_its_email() {
        let team = Team::start().await;
        let gate = AdminGate::new(Auth::Cloudflare(team.verifier().login(ADMIN)), app());
        for email in [
            Some(json!("someone@example.com")),
            None,
            Some(json!(null)),
            Some(json!(7)),
        ] {
            let token = sign(&with_email(
                team.person_claims(ADMIN, "x@example.com"),
                email.as_ref(),
            ));
            let read = gate.admit(&Method::GET, &request(&token, None)).await;
            assert!(matches!(read, Ok(Admission::Read)), "{email:?}: {read:?}");
        }
    }

    #[tokio::test]
    async fn a_persons_debug_never_prints_the_email() {
        let team = Team::start().await;
        let gate = family(&team);
        let token = sign(&team.person_claims(FAMILY, "someone@example.com"));
        let admitted = gate.admit(&Method::GET, &request(&token, None)).await;
        let (person, _) = admitted.as_ref().unwrap();
        assert_eq!(format!("{person:?}"), "Person(..)");
        assert!(!format!("{admitted:?}").contains("someone"), "{admitted:?}");
    }
}
