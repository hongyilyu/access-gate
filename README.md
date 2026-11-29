# access-gate

The gates of an app's pages. The app sits behind an identity-aware proxy and checks the proxy's word again itself, through a gate. cameo and notion-rss gate their admin pages with `AdminGate`. `PersonGate` is for pages that keep each person's data apart.

Both gates decide every request in the same order:

1. A write (any method but GET and HEAD) must send an `Origin`, or a `Referer` when it sends no `Origin`, and every one must name the app's origin. Otherwise the answer is 403. This check runs first, so a forged write costs nothing. A browser sends `Origin: null` for a form post from a page whose `Referrer-Policy` is `no-referrer`, so a page whose forms must pass uses another policy, such as `same-origin`. A `fetch` write in its default mode sends its real `Origin` under any policy.
2. The request's login must verify, unless an `AdminGate` holds `Auth::Skip` in a debug build. A missing or bad token is 401. Keys that cannot be fetched are 503.

What passes is an `Admission`. `Admission::Write` carries a `Write`, a proof that only a gate makes, so an app can require one for every write it runs.

## Ways to authenticate

`AdminGate`'s `Auth` has one variant per way. Today there are two:

- `Auth::Cloudflare(login)`: the JWT Cloudflare Access forwards in `Cf-Access-Jwt-Assertion`, verified against the team's keys (`cloudflare` module). The token must be RS256, `iss` must be the team's origin, `aud` must be the application's, and `exp` and `nbf` must hold, with 10 seconds of leeway. The gate reads no other claim. The Access application's Allow policy is the one check of who gets in, so a login that verifies is admitted whatever its email, or none. Keys are trusted for an hour and fetched at most once a minute.
- `Auth::Skip`: no check, for a debug build with no proxy in front. A release build of the crate has no such variant.

To add another way, add a variant and its module, and give its error a variant in `Refusal` with its status. An app that logs `{refusal}` and answers `refusal.status()` needs no change. An app that matches on `Refusal`, as cameo does to keep its own log text, gets a compile error at that match.

## Knowing who signed in

`PersonGate` is for pages that keep each person's data apart. It verifies a Cloudflare Access login as `Auth::Cloudflare` does, in the same order, and answers `(Person, Admission)`.

- `Person::email()` is the identity such an app keeps each person's data under. It is the verified JWT's `email` claim with its ASCII letters lowercased, so `Mom@Example.com` and `mom@example.com` are one person. Nothing else in it changes, for the reasons `Person`'s docs give. It never comes from the `Cf-Access-Authenticated-User-Email` header. The Allow policy still decides who gets in, and the gate compares the email to nothing.
- A token that fails a check is refused by that check. `PersonGate`'s docs name the one exception, a signed token whose `email` serde_json cannot read, which is `Malformed`, 401. Cloudflare signs no such token.
- A login that verifies with no usable email is `PersonRefusal::NoEmail`, 403. Signing in again would bring the same token.
- A service token never passes, since it has no `nbf`, which a login must carry.
- There is no debug bypass, and no way to make a `Person` outside the crate. To develop or test without Cloudflare, verify against a fake team on plain http, which a debug build of the crate allows. `tests/support` here is one.

`PersonRefusal::Refused` wraps the `Refusal` of a check the two gates share. `Person`'s `Debug` prints `Person(..)`, so `{:?}` of a `Person` never prints the email. The request's own headers still carry it.

## Use

```rust
use access_gate::{AdminGate, Admission, Auth, PersonGate, cloudflare};

let team = cloudflare::Team::new(&team_url, |count| log_fetch(count))?;
let admin = AdminGate::new(Auth::Cloudflare(team.login(&admin_aud)), public_origin.clone());
let family = PersonGate::new(team.login(&family_aud), public_origin);

// Under /admin, which its own Access application guards.
match admin.admit(request.method(), request.headers()).await {
    Ok(Admission::Read) => { /* serve the page */ }
    Ok(Admission::Write(write)) => { /* run one write, spending `write` */ }
    Err(refusal) => { /* log `refusal`, answer `refusal.status()` with an empty body */ }
}

// On every other page.
match family.admit(request.method(), request.headers()).await {
    Ok((person, Admission::Read)) => { /* serve the page of `person.email()` */ }
    Ok((person, Admission::Write(write))) => { /* one write to `person.email()`'s data, spending `write` */ }
    Err(refusal) => { /* log `refusal`, answer `refusal.status()` with an empty body */ }
}
```

`cloudflare::Team::service_token` verifies Access service tokens for a gate of the app's own, as cameo's upload gate does. Clones of a `Team` share one key cache. `Team::watch` reads that cache for a status page and never fetches.

The crate writes no log line. Every error is `Copy` and names only the check that failed. None quotes the token, its `kid`, an email, or text from the keys endpoint.

## Depend on it

```toml
access-gate = { git = "https://github.com/hongyilyu/access-gate", rev = "<commit>" }
```
