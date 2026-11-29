//! Both gates against a fake Access team, through the public API.

#[cfg(debug_assertions)]
mod support;

/// Tests that verify a token, which needs a key fetch from the fake team over plain http, and
/// only a debug build of access-gate fetches over plain http.
#[cfg(debug_assertions)]
mod verified {
    use access_gate::{AdminGate, Admission, Auth};
    use http::Method;
    use serde_json::json;

    use crate::support::{ADMIN, Team, app, request, sign};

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
            let mut claims = team.login(ADMIN, "someone@example.com");
            match &email {
                Some(email) => claims["email"] = email.clone(),
                None => drop(claims.as_object_mut().unwrap().remove("email")),
            }
            let token = sign(&claims);
            let read = gate.admit(&Method::GET, &request(&token, None)).await;
            assert!(matches!(read, Ok(Admission::Read)), "{email:?}: {read:?}");
        }
    }
}
