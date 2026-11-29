//! An Access team served by wiremock on 127.0.0.1: an RSA key generated here and published as
//! a JWKS, and tokens signed here with aws-lc-rs rather than by the jsonwebtoken that verifies
//! them. Modeled on cameo's `tests/support/team.rs`. Only a debug build of access-gate fetches
//! keys over plain http, so only a debug build verifies a token against it.

use std::fmt::Display;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use access_gate::cloudflare;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use url::{Origin, Url};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The family's Access application, which a `PersonGate` admits logins to.
pub const FAMILY: &str = "test-family-application-aud";

/// The origin the app is served at, which a write must come from.
pub const APP: &str = "https://app.test";

/// The key the team signs with, published as `k1`.
static KEY: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::generate(KeySize::Rsa2048).unwrap());

/// The origin a write must come from, as a gate takes it.
pub fn app() -> Origin {
    Url::parse(APP).unwrap().origin()
}

/// Seconds since the epoch, by the wall clock jsonwebtoken checks `exp` against.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The Access team: its keys endpoint, and the issuer its tokens name.
pub struct Team(MockServer);

impl Team {
    /// A team on a port the OS picks, publishing `k1`.
    pub async fn start() -> Team {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/cdn-cgi/access/certs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks()))
            .mount(&server)
            .await;
        Team(server)
    }

    /// The requests the keys endpoint has had.
    pub async fn fetches(&self) -> usize {
        self.0.received_requests().await.unwrap().len()
    }

    /// The mock's origin, `http://127.0.0.1:PORT`: the issuer its tokens name.
    pub fn issuer(&self) -> String {
        self.0.uri()
    }

    /// access-gate's view of this team, with a cache of its own.
    pub fn verifier(&self) -> cloudflare::Team {
        cloudflare::Team::new(&Url::parse(&self.issuer()).unwrap(), |_| {}).unwrap()
    }

    /// A person's claims for a login to the application of `audience`, as Access issues them,
    /// with `email` as given, valid for another hour.
    pub fn person_claims(&self, audience: &str, email: &str) -> Value {
        let now = now();
        json!({
            "aud": [audience],
            "email": email,
            "exp": now + 3600,
            "iat": now,
            "nbf": now,
            "iss": self.issuer(),
            "type": "app",
            "identity_nonce": "nonce",
            "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
            "country": "GB",
        })
    }
}

/// `k1` as Cloudflare's keys endpoint serves it.
fn jwks() -> Value {
    let public = KEY.public_key();
    json!({ "keys": [{
        "kid": "k1",
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "e": b64(public.exponent().big_endian_without_leading_zero()),
        "n": b64(public.modulus().big_endian_without_leading_zero()),
    }] })
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A JWT of `claims`, a `Value` or raw JSON text, signed RS256 (PKCS#1 v1.5, SHA-256) with `k1`.
pub fn sign(claims: &impl Display) -> String {
    let header = json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" });
    let message = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
    let mut signature = vec![0; KEY.public_modulus_len()];
    KEY.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{message}.{}", b64(signature))
}

/// `token` with its payload replaced by `claims`, keeping its header and signature, which did not
/// sign `claims`. Only the tests that verify a token use it, and only a debug build runs them.
#[cfg(debug_assertions)]
pub fn with_payload(token: &str, claims: &impl Display) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    format!("{}.{}.{}", parts[0], b64(claims.to_string()), parts[2])
}

/// The headers of a request that sends `token` as Access forwards it, and `origin` as its
/// `Origin` when there is one.
pub fn request(token: &str, origin: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "cf-access-jwt-assertion",
        HeaderValue::from_str(token).unwrap(),
    );
    if let Some(origin) = origin {
        headers.insert(http::header::ORIGIN, HeaderValue::from_str(origin).unwrap());
    }
    headers
}
