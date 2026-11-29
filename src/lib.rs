//! The gates of an app's pages, for an app that sits behind an identity-aware proxy.
//!
//! Both gates decide in the same order. A write must come from the app's own origin. Then the
//! request's login must verify, unless an [`AdminGate`] holds [`Auth::Skip`]. What passes is an
//! [`Admission`]. What does not is a [`Refusal`], or from a [`PersonGate`] a [`PersonRefusal`],
//! whose `status` is the answer.
//!
//! - [`AdminGate`] is for a page that needs only a verified login, such as an admin page. It
//!   does not say who signed in. Each way it authenticates is an [`Auth`] variant:
//!   [`Auth::Cloudflare`], Cloudflare Access's JWT checked again in the app ([`cloudflare`]),
//!   or [`Auth::Skip`], no check at all, in a debug build only.
//! - [`PersonGate`] is for pages that keep each person's data apart. It verifies a Cloudflare
//!   Access login as [`Auth::Cloudflare`] does, and names the [`Person`] whose `email` the
//!   verified JWT carries. It refuses a verified login with no usable email, which an
//!   `AdminGate` admits.
//!
//! The Access application's Allow policy is the one check of who gets in, so neither gate
//! compares an email with anything. A [`Person`] is the identity an app keeps each person's data
//! under. It comes only from the verified JWT's `email` claim, never from the
//! `Cf-Access-Authenticated-User-Email` header.
//!
//! The [`cloudflare`] module also verifies service tokens, for a gate of the app's own.
//! [`sent_from`] says which origin a request claims to come from, for a gate with its own rule.
//!
//! The crate writes no log line. A refusal names only the check that failed, never a byte of a
//! token, an email, nor text from a keys endpoint or the HTTP client, so an app can log any of
//! them as they are.

pub mod cloudflare;

use std::fmt;

use http::header::{ORIGIN, REFERER};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use url::{Origin, Url};

/// How an [`AdminGate`] tells a signed-in operator from a stranger.
pub enum Auth {
    /// A login to the admin application in Cloudflare Access, by the JWT Access forwards. It
    /// reads no claim beyond the four a login must carry. The application's Allow policy is the
    /// one check of who gets in, so a token that verifies is admitted, whatever its email, or
    /// none. A page that must know who signed in uses a [`PersonGate`].
    Cloudflare(cloudflare::Login),
    /// Every request is the operator's, and nothing is read: for a debug build with no proxy in
    /// front. A build of this crate without debug assertions, as `--release` makes it, has no
    /// such variant, so the bypass cannot reach a deployed binary. An app gates its own use of
    /// it on its own `cfg(debug_assertions)`, and never matches on `Auth`, since a test profile
    /// may turn debug assertions off for the app alone. A [`PersonGate`] has no such bypass in
    /// any build.
    #[cfg(debug_assertions)]
    Skip,
}

impl Auth {
    async fn check(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        match self {
            Auth::Cloudflare(login) => Ok(login.verify(headers).await?),
            #[cfg(debug_assertions)]
            Auth::Skip => Ok(()),
        }
    }
}

/// An admin page's gate. [`AdminGate::admit`] decides in this order:
///
/// 1. For any method but GET and HEAD, the request must send an `Origin`, or a `Referer` when
///    it sends no `Origin`, and every one must name the app's origin, or the answer is
///    [`Refusal::CrossOrigin`]. A proxy's session cookie may be `SameSite=None`, as Cloudflare
///    Access's is, so authentication alone would let another site's form post arrive signed in.
///    This check comes first, so a forged write costs the [`Auth`] nothing, such as a key
///    fetch.
/// 2. The gate's [`Auth`].
pub struct AdminGate {
    /// The origin a write must come from.
    origin: Origin,
    auth: Auth,
}

impl AdminGate {
    /// The gate for an admin page served at `origin`, which admits who `auth` admits. Fetches
    /// nothing yet.
    pub fn new(auth: Auth, origin: Origin) -> AdminGate {
        AdminGate { origin, auth }
    }

    /// Admits a request with `method` and `headers`, or says why not, in the order the type
    /// names. It reads only the method and the headers, so it runs before any of the body is
    /// read.
    pub async fn admit(&self, method: &Method, headers: &HeaderMap) -> Result<Admission, Refusal> {
        let writes = writes(method, headers, &self.origin)?;
        self.auth.check(headers).await?;
        Ok(admission(writes))
    }
}

/// The gate of pages that keep each person's data apart. [`PersonGate::admit`] decides in
/// [`AdminGate`]'s order, and says who:
///
/// 1. For any method but GET and HEAD, the Origin rule, exactly as [`AdminGate`]'s:
///    [`Refusal::CrossOrigin`] before any key work.
/// 2. The request's login, verified as [`Auth::Cloudflare`] verifies one. A token that fails a
///    check is refused by that check, with one exception. jsonwebtoken parses the claims after
///    the signature check and before the `exp`, `nbf`, `iss`, and `aud` checks. So a signed
///    token whose `email` serde_json cannot read is [`cloudflare::TokenError::Malformed`], even
///    when it has expired. Such an `email` can be a lone surrogate escape, a number past `f64`'s
///    range, nesting deeper than 128, or a second `email` key. Cloudflare signs no such token. A
///    service token has no `nbf`, so it never passes.
/// 3. The login's `email`: a [`Person`], or [`PersonRefusal::NoEmail`].
///
/// It has no debug bypass, so every [`Person`] comes from a verified JWT.
pub struct PersonGate {
    /// The origin a write must come from.
    origin: Origin,
    login: cloudflare::Login,
}

impl PersonGate {
    /// The gate for pages served at `origin`. It admits a login that `login` verifies and whose
    /// `email` is a non-empty string. Fetches nothing yet.
    pub fn new(login: cloudflare::Login, origin: Origin) -> PersonGate {
        PersonGate { origin, login }
    }

    /// Admits a request with `method` and `headers`, and names who sent it, or says why not,
    /// in the order the type names. It reads only the method and the headers, so it runs
    /// before any of the body is read.
    pub async fn admit(
        &self,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<(Person, Admission), PersonRefusal> {
        let writes = writes(method, headers, &self.origin)?;
        let person = self
            .login
            .person(headers)
            .await
            .map_err(Refusal::from)?
            .ok_or(PersonRefusal::NoEmail)?;
        Ok((person, admission(writes)))
    }
}

/// Whether a request writes: `false` for GET and HEAD. A write whose `Origin`, or `Referer`
/// when it sends no `Origin`, does not name `origin` is [`Refusal::CrossOrigin`].
fn writes(method: &Method, headers: &HeaderMap, origin: &Origin) -> Result<bool, Refusal> {
    let writes = !matches!(*method, Method::GET | Method::HEAD);
    if writes && sent_from(headers, origin) != SentFrom::Here {
        return Err(Refusal::CrossOrigin);
    }
    Ok(writes)
}

/// What an admitted request may do. Called only once every check has passed, so no [`Write`]
/// exists for a request that was refused.
fn admission(writes: bool) -> Admission {
    if writes {
        Admission::Write(Write(()))
    } else {
        Admission::Read
    }
}

/// Someone a [`PersonGate`] admitted, by the `email` claim of their verified JWT with its ASCII
/// letters lowercased, so `Mom@Example.com` and `mom@example.com` are one person. Nothing else
/// in it changes. Nothing is trimmed, and no letter past ASCII is folded, since Unicode
/// lowercasing turns a Kelvin sign (U+212A) into `k` and so joins two addresses, and its tables
/// grow with each Unicode version Rust takes up. Two are equal when their emails are equal byte
/// for byte. Only this crate makes one, from a verified JWT.
///
/// `Debug` prints `Person(..)`, so `{:?}` of a `Person`, or of a value that holds one such as
/// what [`PersonGate::admit`] returns, never prints the email. The request's own headers still
/// carry it. [`Person::email`] is the one way to it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Person {
    email: String,
}

impl Person {
    /// The person a verified JWT's `email` claim names, or `None` for an empty one.
    pub(crate) fn from_claim(mut email: String) -> Option<Person> {
        if email.is_empty() {
            return None;
        }
        email.make_ascii_lowercase();
        Some(Person { email })
    }

    /// The email, ASCII-lowercased and never empty: the key an app keeps this person's data
    /// under.
    pub fn email(&self) -> &str {
        &self.email
    }
}

impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Person(..)")
    }
}

/// What a gate lets an admitted request do. Only a gate's `admit` makes an `Admission::Write`,
/// since no one outside this crate can make a [`Write`].
#[must_use]
#[derive(Debug)]
pub enum Admission {
    /// GET or HEAD: read a page or an asset. It holds no [`Write`], so nothing that needs one
    /// can run on it.
    Read,
    /// Any other method, sent from the app's origin by someone the gate admits: one write,
    /// which spends the [`Write`].
    Write(Write),
}

/// Proof that a gate admitted a write. Only a gate's `admit` makes one, since its field is
/// private to this crate. Not `Clone` or `Copy`, so an app whose writes each take one by value
/// makes at most one write per admission.
#[derive(Debug)]
pub struct Write(());

/// Why an [`AdminGate`] refused a request, or why a [`PersonGate`] did at a check the two share:
/// the Origin rule, or the login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A write whose `Origin`, or whose `Referer` when it sends no `Origin`, names another
    /// origin, `null`, or something that is not a URL, or that sends neither.
    #[error("a write whose Origin or Referer names another origin, or none")]
    CrossOrigin,
    /// The request's Cloudflare Access login did not verify.
    #[error(transparent)]
    Cloudflare(#[from] cloudflare::VerifyError),
}

impl Refusal {
    /// 403 for another origin, and the login's own status otherwise. Every variant is named,
    /// so a new one has to be placed.
    pub fn status(&self) -> StatusCode {
        match self {
            Refusal::CrossOrigin => StatusCode::FORBIDDEN,
            Refusal::Cloudflare(error) => error.status(),
        }
    }
}

/// Why a [`PersonGate`] refused a request: a check [`AdminGate`] makes too, or a login that
/// verified but names no one. It holds no claim, so no email reaches a log through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PersonRefusal {
    /// The Origin rule, or the login's verification.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// A login that passed every check, whose `email` is missing, `null`, not a string, or
    /// empty. Signing in again would bring the same token, so it is 403, not 401.
    #[error("a verified login with no usable email")]
    NoEmail,
}

impl PersonRefusal {
    /// [`Refusal::status`] for a check [`AdminGate`] makes too, and 403 for a login that names
    /// no one. Every variant is named, so a new one has to be placed.
    pub fn status(&self) -> StatusCode {
        match self {
            PersonRefusal::Refused(refusal) => refusal.status(),
            PersonRefusal::NoEmail => StatusCode::FORBIDDEN,
        }
    }
}

/// Which origin a request claims to come from, by [`sent_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentFrom {
    /// It sends neither an `Origin` nor a `Referer`, as an app that is not a browser does.
    Nowhere,
    /// Every `Origin` it sends, or every `Referer` when it sends no `Origin`, names the origin.
    Here,
    /// At least one names another origin, `null`, or something that is not a URL.
    Elsewhere,
}

/// What `headers` say of where a request came from, against `origin`. Each `Origin` header is
/// read, or each `Referer` when there is no `Origin`, and every one must name `origin`, so a
/// gate never has to pick which to believe. A value names `origin` when it is UTF-8, parses as
/// a URL, and has the same scheme, host, and port, a default port written or not.
pub fn sent_from(headers: &HeaderMap, origin: &Origin) -> SentFrom {
    let named = if headers.contains_key(ORIGIN) {
        ORIGIN
    } else {
        REFERER
    };
    let mut sent = headers.get_all(named).iter().peekable();
    if sent.peek().is_none() {
        SentFrom::Nowhere
    } else if sent.all(|value| names(origin, value)) {
        SentFrom::Here
    } else {
        SentFrom::Elsewhere
    }
}

fn names(origin: &Origin, value: &HeaderValue) -> bool {
    value
        .to_str()
        .ok()
        .and_then(|value| Url::parse(value).ok())
        .is_some_and(|url| url.origin() == *origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Url::parse("https://app.test").unwrap().origin()
    }

    fn headers(sent: &[(http::HeaderName, HeaderValue)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in sent.iter().cloned() {
            headers.append(name, value);
        }
        headers
    }

    #[test]
    fn every_origin_or_else_every_referer_must_name_the_origin() {
        use SentFrom::{Elsewhere, Here, Nowhere};
        let o = |value: &str| (ORIGIN, HeaderValue::from_str(value).unwrap());
        let r = |value: &str| (REFERER, HeaderValue::from_str(value).unwrap());
        let not_text = HeaderValue::from_bytes(b"https://app.test\xff").unwrap();
        for (sent, expected) in [
            (vec![], Nowhere),
            (vec![o("https://app.test")], Here),
            (vec![o("https://app.test:443")], Here),
            (vec![r("https://app.test/admin/clients")], Here),
            (vec![o("https://app.test"), o("https://app.test")], Here),
            // The Referer is not read when there is an Origin.
            (
                vec![o("https://app.test"), r("https://evil.example/")],
                Here,
            ),
            (vec![o("null")], Elsewhere),
            (vec![o("https://evil.example")], Elsewhere),
            (vec![o("http://app.test")], Elsewhere),
            (vec![o("https://app.test.evil.example")], Elsewhere),
            (vec![o("https://app.test:8443")], Elsewhere),
            (
                vec![o("https://app.test"), o("https://evil.example")],
                Elsewhere,
            ),
            (
                vec![o("https://evil.example"), r("https://app.test/")],
                Elsewhere,
            ),
            (vec![r("https://evil.example/admin")], Elsewhere),
            (vec![r("/admin")], Elsewhere),
            (vec![(ORIGIN, not_text)], Elsewhere),
        ] {
            assert_eq!(sent_from(&headers(&sent), &origin()), expected, "{sent:?}");
        }
    }

    /// Runs without debug assertions too. The team is unreachable, so a test that got as far as
    /// a key fetch would fail with `Keys`, not the refusal it expects.
    #[tokio::test]
    async fn a_write_from_elsewhere_is_refused_before_the_token_and_a_read_needs_one() {
        let url = Url::parse("https://127.0.0.1:1/").unwrap();
        let team = cloudflare::Team::new(&url, |_| panic!("no fetch")).unwrap();
        let gate = AdminGate::new(Auth::Cloudflare(team.login("admin")), origin());
        let elsewhere = headers(&[(ORIGIN, HeaderValue::from_static("https://evil.example"))]);
        let refused = gate.admit(&Method::POST, &elsewhere).await.unwrap_err();
        assert_eq!(refused, Refusal::CrossOrigin);
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let here = headers(&[(ORIGIN, HeaderValue::from_static("https://app.test"))]);
        for (method, sent) in [(Method::GET, &elsewhere), (Method::POST, &here)] {
            let refused = gate.admit(&method, sent).await.unwrap_err();
            assert_eq!(
                refused,
                Refusal::Cloudflare(cloudflare::VerifyError::NoToken),
                "{method}"
            );
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{method}");
        }
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_gate_that_skips_auth_still_refuses_a_write_from_elsewhere() {
        let gate = AdminGate::new(Auth::Skip, origin());
        let none = HeaderMap::new();
        let here = headers(&[(ORIGIN, HeaderValue::from_static("https://app.test"))]);
        let elsewhere = headers(&[(ORIGIN, HeaderValue::from_static("https://evil.example"))]);
        assert!(matches!(
            gate.admit(&Method::GET, &none).await,
            Ok(Admission::Read)
        ));
        assert!(matches!(
            gate.admit(&Method::HEAD, &elsewhere).await,
            Ok(Admission::Read)
        ));
        assert!(matches!(
            gate.admit(&Method::POST, &here).await,
            Ok(Admission::Write(_))
        ));
        for sent in [&none, &elsewhere] {
            let refused = gate.admit(&Method::POST, sent).await.unwrap_err();
            assert_eq!(refused, Refusal::CrossOrigin);
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        }
    }
}
