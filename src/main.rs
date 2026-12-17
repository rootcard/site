//! A rootcard home: the site and the host in one binary. rootcard.org runs it; `home.toml` makes it any home.
//!
//! One binary serves the static site (embedded at build time from `web/`, configured by `home.toml`) and the rootcard
//! host protocol under `<base URL>/v0` through `rootcard_host::http::route`, with SQLite storage and the recommended rate
//! limits. The base URL is the site's origin (`https://rootcard.org` for rootcard.org), so the pages it serves derive the
//! address they sign from `location.origin` (HOST_PROTOCOL.md §1).
#![forbid(unsafe_code)]

#[allow(dead_code)] // `flags` and `MODES` are for build.rs, which checks the markers
mod cond;
mod limits;
mod pages;
mod registration;
mod store;

mod assets {
    pub struct Asset {
        pub path: &'static str,
        pub body: &'static [u8],
        pub mime: &'static str,
        pub etag: &'static str,
    }
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use limits::{INVITE, Limiter, classify};
use pages::Site;
use registration::{Mode, Registration};
use rootcard::encoding::{hex_decode, hex_encode};
use rootcard_host::http::{MAX_BODY, Request as HostRequest, Response as HostResponse, route, well_known};
use rootcard_host::peer::PeerHeaders;
use rootcard_host::store::IdentityStore;
use rootcard_host::{Host, HostConfig, RealmConfig, UsernamePolicy};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use store::Db;
use zeroize::Zeroizing;

type SiteHost = Host<Db, Db, Db>;

/// The home this binary was built for (`home.toml`, through build.rs): the defaults of `ROOTCARD_SITE_URLS` and
/// `ROOTCARD_SITE_REALMS`.
const HOME_URL: &str = env!("ROOTCARD_HOME_URL");
const HOME_REALM: &str = env!("ROOTCARD_HOME_REALM");

/// Requests to the host protocol that are read and handled at once. With bodies of at most `MAX_BODY` (6 MiB) this
/// bounds what request bodies can hold in memory.
const API_CONCURRENCY: usize = 32;

/// How long a request body may take to arrive.
const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The path of the host pointer ([HST-23]), at the root of the origin.
const WELL_KNOWN_PATH: &str = rootcard::WELL_KNOWN_PATH;

struct App {
    host: SiteHost,
    db: Db,
    limiter: Limiter,
    /// Which peers may name the client address in `X-Forwarded-For` (`ROOTCARD_SITE_TRUST_PROXY`).
    trust_proxy: TrustProxy,
    /// Requests to the host protocol that are read or handled at once; more are answered `503` ([`API_CONCURRENCY`]).
    busy: Arc<tokio::sync::Semaphore>,
    https: bool,
    /// The number of identities homed here, for `/stats.json`: counted by the sweeper once a minute, so that the page
    /// cannot make anyone hold the database lock for a table scan.
    cards: AtomicI64,
    /// The body of `/.well-known/rootcard-link`, if this home has one.
    link_tokens: Option<String>,
    /// Who may get an identity here (`ROOTCARD_SITE_REGISTRATION`).
    registration: Registration,
    /// The pages served (`ROOTCARD_SITE_PAGES`), with their conditional parts applied.
    site: Site,
    /// The policies sent with the pages: [`CSP`] and [`CSP_LINKS`], with WebPulse allowed when it is on.
    csp: &'static str,
    csp_links: &'static str,
}

/// The strict policy for every page the site serves: they handle passwords (rootcard THREAT_MODEL.md T19), so no inline
/// script and nothing from a third party.
const CSP: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data: blob:; \
    connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// The policy of the pages that check linked accounts (SPEC §12.3), `/card` and `/account`: the same, except that the
/// browser may fetch from any https origin. A check reads a service's answer (GitHub's API, a website's
/// `/.well-known/rootcard-link`, DNS over HTTPS) only as data ([LNK-9]); scripts and styles stay this origin's own. The
/// pages fetch only when the user asks for a check.
const CSP_LINKS: &str = "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data: blob:; \
    connect-src 'self' https:; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// The origin of the WebPulse page view tracker: added to `script-src` and `connect-src` only when
/// `ROOTCARD_SITE_WEBPULSE_ID` is set (`web/_partials/base.html` loads it then), and never for the pages of
/// [`pages::UNTRACKED`].
const WEBPULSE_ORIGIN: &str = "https://track.webpulseanalytics.com";

/// `policy` with the WebPulse tracker allowed: its script, and its reports where `connect-src` is `'self'` alone.
fn with_webpulse(policy: &str) -> String {
    policy
        .replace("script-src 'self'", &format!("script-src 'self' {WEBPULSE_ORIGIN}"))
        .replace("connect-src 'self';", &format!("connect-src 'self' {WEBPULSE_ORIGIN};"))
}

/// The pages served with [`CSP_LINKS`].
const LINK_PAGES: [&str; 2] = ["/card.html", "/account.html"];

/// Where a website holds the link tokens of its owner's identities (the registry's `web` service).
const LINK_TOKEN_PATH: &str = "/.well-known/rootcard-link";

/// The operator's account id from `home.toml`, or empty.
const OPERATOR_ACCOUNT: &str = env!("ROOTCARD_HOME_OPERATOR_ACCOUNT");

/// The body of `/.well-known/rootcard-link`: the operator's link token ([LNK-5]), or `None` when `home.toml` names no
/// operator account. A malformed id is an error, reported at start.
fn link_token_file() -> Result<Option<String>, String> {
    if OPERATOR_ACCOUNT.is_empty() {
        return Ok(None);
    }
    rootcard::links::link_token(OPERATOR_ACCOUNT)
        .map(|t| Some(format!("{t}\n")))
        .map_err(|e| format!("home.toml: operator_account is not an account id ({e})"))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random(buf: &mut [u8]) {
    // Without a working random generator the host must not issue challenges or tokens.
    if getrandom::fill(buf).is_err() {
        eprintln!("fatal: the operating system's random generator failed");
        std::process::abort();
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("rootcard-site: {msg}");
    std::process::exit(2)
}

/// The host key: `ROOTCARD_SITE_SEED` (64 hex), or the file `ROOTCARD_SITE_KEY_FILE` (default `host.key`), created with
/// a fresh key on first start. The key signs receipts ([HST-17]); keep it with the database.
fn host_seed() -> Zeroizing<[u8; 32]> {
    let parse = |text: &str| -> Zeroizing<[u8; 32]> {
        let bytes = Zeroizing::new(hex_decode(text.trim()).unwrap_or_else(|_| fail("the host key is not hex")));
        if bytes.len() != 32 {
            fail("the host key is not 32 bytes");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        seed
    };
    if let Some(hex) = env("ROOTCARD_SITE_SEED") {
        return parse(&hex);
    }
    let path = PathBuf::from(env("ROOTCARD_SITE_KEY_FILE").unwrap_or_else(|| "host.key".into()));
    match std::fs::read_to_string(&path) {
        Ok(text) => parse(&Zeroizing::new(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = Zeroizing::new([0u8; 32]);
            random(&mut seed[..]);
            write_secret(&path, &Zeroizing::new(hex_encode(&seed[..])));
            eprintln!("rootcard-site: created a new host key in {}", path.display());
            seed
        }
        Err(e) => fail(format!("{}: {e}", path.display())),
    }
}

#[cfg(unix)]
fn write_secret(path: &std::path::Path, text: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
    f.write_all(text.as_bytes())
        .unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
}

#[cfg(not(unix))]
fn write_secret(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
}

/// The base URLs of `ROOTCARD_SITE_URLS`, the first preferred.
fn base_urls() -> Vec<String> {
    env("ROOTCARD_SITE_URLS")
        .unwrap_or_else(|| HOME_URL.into())
        .split(',')
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect()
}

fn config() -> HostConfig {
    let urls = base_urls();
    for u in &urls {
        // The site is the host, so the base URL is an origin: its pages derive it from `location.origin`.
        if u.splitn(4, '/').nth(3).is_some() {
            fail(format!(
                "{u}: the site serves the host at the root of its origin; use a base URL without a path"
            ));
        }
    }
    let realms = env("ROOTCARD_SITE_REALMS")
        .unwrap_or_else(|| HOME_REALM.into())
        .split(',')
        .map(|r| RealmConfig {
            realm: r.trim().to_string(),
            policy: UsernamePolicy::DEFAULT,
        })
        .collect();
    let retired_keys = env("ROOTCARD_SITE_RETIRED_KEYS")
        .map(|v| {
            v.split(',')
                .map(|k| {
                    hex_decode(k.trim())
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .unwrap_or_else(|| fail("ROOTCARD_SITE_RETIRED_KEYS: 32-byte hex public keys"))
                })
                .collect()
        })
        .unwrap_or_default();
    let config = HostConfig {
        key_seed: host_seed(),
        retired_keys,
        urls,
        realms,
        peers: Vec::new(),
    };
    if config.check().is_err() {
        fail("ROOTCARD_SITE_URLS: base URLs are https:// (http:// only on loopback), without /v0 ([HST-22])");
    }
    config
}

const USAGE: &str = "usage: rootcard-site            run the home (configured by ROOTCARD_SITE_* variables)
       rootcard-site invite [NOTE] make an invite, add it to ROOTCARD_SITE_INVITES_FILE with NOTE as its comment,
                                   and print the registration link that carries it";

/// `rootcard-site invite [note]`: a new invite, added to the invites file, and its link on standard output.
fn invite_command(note: &[String]) {
    let token = registration::new_token(random);
    let url = base_urls().into_iter().next().unwrap_or_else(|| HOME_URL.into());
    match env("ROOTCARD_SITE_INVITES_FILE").map(PathBuf::from) {
        Some(path) => {
            registration::append(&path, &token, &note.join(" "))
                .unwrap_or_else(|e| fail(format!("{}: {e}", path.display())));
            eprintln!(
                "Added the invite to {}. It works until you delete its line.",
                path.display()
            );
        }
        None => eprintln!(
            "Not saved anywhere: set ROOTCARD_SITE_INVITES_FILE to have `rootcard-site invite` add it there, \
             or add {token} to ROOTCARD_SITE_INVITES and restart."
        ),
    }
    match Registration::from_env(env) {
        Ok(r) if r.mode != Mode::Invite => eprintln!(
            "Note: registration here is {}; invites count only with ROOTCARD_SITE_REGISTRATION=invite.",
            r.mode.name()
        ),
        Err(e) => eprintln!("Note: the server would not start: {e}"),
        Ok(_) => {}
    }
    if pages::select(env("ROOTCARD_SITE_PAGES").as_deref()).is_ok_and(|p| !p.iter().any(|p| p == "create")) {
        eprintln!("Note: ROOTCARD_SITE_PAGES leaves out create, so the link leads to a page this home does not serve.");
    }
    println!("{url}/create#invite={token}");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {}
        Some("invite") => return invite_command(&args[1..]),
        Some("-h" | "--help" | "help") => return println!("{USAGE}"),
        Some(other) => fail(format!("unknown command {other:?}\n{USAGE}")),
    }
    let registration = Registration::from_env(env).unwrap_or_else(|e| fail(e));
    let chosen = pages::select(env("ROOTCARD_SITE_PAGES").as_deref()).unwrap_or_else(|e| fail(e));
    let webpulse = pages::webpulse_id(env("ROOTCARD_SITE_WEBPULSE_ID").as_deref()).unwrap_or_else(|e| fail(e));
    let (csp, csp_links): (&'static str, &'static str) = match webpulse {
        Some(_) => (String::leak(with_webpulse(CSP)), String::leak(with_webpulse(CSP_LINKS))),
        None => (CSP, CSP_LINKS),
    };
    let site = Site::new(&chosen, registration.mode, HOME_URL, webpulse.as_deref()).unwrap_or_else(|e| fail(e));
    let config = config();
    let link_tokens = link_token_file().unwrap_or_else(|e| fail(e));
    let https = config.urls.iter().all(|u| u.starts_with("https://"));
    let urls = config.urls.join(", ");
    let db_path = PathBuf::from(env("ROOTCARD_SITE_DB").unwrap_or_else(|| "rootcard-site.db".into()));
    let db = Db::open(&db_path).unwrap_or_else(|e| fail(format!("{}: {e}", db_path.display())));
    let host = Host::new(config, db.clone(), db.clone(), db.clone());
    let key = hex_encode(&host.config.key());
    let app = Arc::new(App {
        host,
        db,
        limiter: Limiter::default(),
        trust_proxy: TrustProxy::parse(env("ROOTCARD_SITE_TRUST_PROXY").as_deref()).unwrap_or_else(|e| fail(e)),
        busy: Arc::new(tokio::sync::Semaphore::new(API_CONCURRENCY)),
        https,
        cards: AtomicI64::new(-1),
        link_tokens,
        registration,
        site,
        csp,
        csp_links,
    });

    let sweeper = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let a = sweeper.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let t = now();
                if let Err(e) = a.db.sweep(t) {
                    eprintln!("rootcard-site: sweep: {e}");
                }
                a.limiter.sweep(t);
                match a.db.count() {
                    Ok(n) => a.cards.store(n, Ordering::Relaxed),
                    Err(e) => eprintln!("rootcard-site: count: {e}"),
                }
            })
            .await;
        }
    });

    let router = axum::Router::new().fallback(handle).with_state(app.clone());
    let bind = env("ROOTCARD_SITE_BIND").unwrap_or_else(|| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| fail(format!("{bind}: {e}")));
    eprintln!(
        "rootcard-site on {bind}, host key {key}, base URL {urls}, registration {}, pages {}",
        app.registration.mode.name(),
        app.site.pages.join(", ")
    );
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await
        .unwrap_or_else(|e| fail(e));
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Whether the first path segment is an API version (`/v0`, `/v1`, …): those paths belong to the host protocol.
fn is_api(path: &str) -> bool {
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    first.len() >= 2 && first.starts_with('v') && first[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Whether `ip` is an address a reverse proxy of this site connects from: loopback, private or link-local. A client on
/// the public internet that reaches the site directly cannot choose its address with `X-Forwarded-For`.
fn is_proxy_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_proxy_address(v4.into()),
            None => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
        },
    }
}

/// Which connecting peers are trusted to name the client in `X-Forwarded-For` (`ROOTCARD_SITE_TRUST_PROXY`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustProxy {
    /// Unset: the peer address is the client.
    Off,
    /// `1` or `true`: any loopback, private or link-local peer ([`is_proxy_address`]). Under Docker with a published
    /// port this includes the docker-proxy, so publish the port to the reverse proxy alone.
    Private,
    /// A list of addresses and networks (`172.17.0.1,10.0.0.0/8,::1`): only those.
    List(Vec<(std::net::IpAddr, u8)>),
}

impl TrustProxy {
    fn parse(v: Option<&str>) -> Result<TrustProxy, String> {
        let bad = |e: &str| format!("ROOTCARD_SITE_TRUST_PROXY: {e:?} is not 1, an address or a network");
        match v.map(str::trim) {
            None | Some("") | Some("0") | Some("false") => Ok(TrustProxy::Off),
            Some("1") | Some("true") => Ok(TrustProxy::Private),
            Some(list) => list
                .split(',')
                .map(|e| {
                    let e = e.trim();
                    let (ip, bits) = e.split_once('/').unwrap_or((e, ""));
                    let ip: std::net::IpAddr = ip.parse().map_err(|_| bad(e))?;
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    let bits = if bits.is_empty() {
                        max
                    } else {
                        bits.parse().map_err(|_| bad(e))?
                    };
                    if bits > max {
                        return Err(bad(e));
                    }
                    Ok((ip, bits))
                })
                .collect::<Result<_, _>>()
                .map(TrustProxy::List),
        }
    }

    fn trusts(&self, peer: std::net::IpAddr) -> bool {
        let peer = match peer {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer, std::net::IpAddr::V4),
            v4 => v4,
        };
        match self {
            TrustProxy::Off => false,
            TrustProxy::Private => is_proxy_address(peer),
            TrustProxy::List(nets) => nets.iter().any(|&(net, bits)| match (net, peer) {
                (std::net::IpAddr::V4(n), std::net::IpAddr::V4(p)) => {
                    let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                    u32::from(n) & mask == u32::from(p) & mask
                }
                (std::net::IpAddr::V6(n), std::net::IpAddr::V6(p)) => {
                    let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                    u128::from(n) & mask == u128::from(p) & mask
                }
                _ => false,
            }),
        }
    }
}

/// The address rate limits count a request against. From a trusted proxy: the last `X-Forwarded-For` entry over all the
/// header's lines, the only one the proxy vouches for, if it is an IP address. Otherwise, and for anything else in that
/// place (junk, `[v6]:port`), the peer: an unparsed value would be a fresh limiter key per request.
fn client_address(trust: &TrustProxy, peer: SocketAddr, headers: &HeaderMap) -> String {
    if trust.trusts(peer.ip())
        && let Some(ip) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
    {
        return ip.to_string();
    }
    peer.ip().to_string()
}

fn security_headers(app: &App, h: &mut HeaderMap) {
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    if app.https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }
}

fn json_error(status: u16, code: &str) -> Response {
    let mut r = Response::new(Body::from(format!("{{\"error\":\"{code}\"}}")));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn handle(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
) -> Response {
    let path = req.uri().path().to_string();
    let mut res = if is_api(&path) {
        api(&app, peer, req).await
    } else if path == WELL_KNOWN_PATH {
        host_pointer(&app, req.method(), req.headers())
    } else if path == LINK_TOKEN_PATH && app.link_tokens.is_some() {
        link_tokens(&app, req.method())
    } else if path == INVITE_PATH {
        invite_check(&app, peer, req.method(), req.headers())
    } else {
        site(&app, req.method(), &path, req.uri().query(), req.headers()).await
    };
    security_headers(&app, res.headers_mut());
    res
}

async fn api(app: &Arc<App>, peer: SocketAddr, req: axum::extract::Request) -> Response {
    let method = req.method().as_str().to_string();
    let path_only = req.uri().path().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| path_only.clone());
    let headers = req.headers().clone();
    let address = client_address(&app.trust_proxy, peer, &headers);
    // The path relative to the API root, for the rate-limit classes (`/v0/id/register` → `/id/register`).
    let relative = path_only
        .splitn(3, '/')
        .nth(2)
        .map(|p| format!("/{p}"))
        .unwrap_or_default();
    let (class, account) = classify(&method, &relative);
    if let Err(retry) = app.limiter.check(&class, &address, account, now()) {
        let mut r = json_error(429, "rate_limited");
        if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    // Bounded memory: at most API_CONCURRENCY requests are read and handled at once, each body is at most MAX_BODY and
    // must arrive within BODY_TIMEOUT, and methods without a body in the protocol are not read at all.
    let Ok(_permit) = app.busy.clone().try_acquire_owned() else {
        let mut r = json_error(503, "busy");
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return r;
    };
    let body: Vec<u8> = if matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        Vec::new()
    } else {
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|n| n > MAX_BODY)
        {
            return json_error(413, "too_large");
        }
        match tokio::time::timeout(BODY_TIMEOUT, to_bytes(req.into_body(), MAX_BODY)).await {
            Ok(Ok(body)) => body.into(),
            Ok(Err(_)) => return json_error(413, "too_large"),
            Err(_) => return json_error(408, "timeout"),
        }
    };
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let peer_headers = match (
        header("rootcard-peer-key"),
        header("rootcard-peer-time").and_then(|t| t.parse().ok()),
        header("rootcard-peer-sig"),
    ) {
        (Some(key), Some(time), Some(sig)) => Some(PeerHeaders { key, time, sig }),
        _ => None,
    };
    let host_req = HostRequest {
        method,
        path,
        bearer: header("authorization").and_then(|v| v.strip_prefix("Bearer ").map(str::to_string)),
        peer: peer_headers,
        body,
    };
    let gate = registration_gate(&host_req.method, &relative);
    let invite = header(registration::HEADER);
    let a = app.clone();
    let Ok(out) = tokio::task::spawn_blocking(move || {
        if let Some(account) = gate {
            // Only a new identity needs to be let in: an instance for one homed here already is its own business.
            let new = account.is_none_or(|acc| !matches!(a.db.load(&acc), Ok(Some(_))));
            if new {
                a.registration.check(invite.as_deref())?;
            }
        }
        Ok(route(&a.host, &host_req, now(), &mut random))
    })
    .await
    else {
        return json_error(500, "internal");
    };
    let out = match out {
        Ok(out) => out,
        Err(code) => return json_error(403, code),
    };
    if is_guess(&out) {
        app.limiter.failed(&class, account, now());
    }
    let mut r = host_response(out);
    if app.registration.mode == Mode::Invite
        && let Some(v) = r.headers().get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        && let Ok(v) = HeaderValue::from_str(&format!("{}, Rootcard-Invite", v.to_str().unwrap_or("")))
    {
        r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v);
    }
    r
}

/// Whether an answer is a failed guess of a password or a key: a signature that did not verify, which the host checks
/// only after it has taken the request's challenge ([LGN-1], [FET-1]). Only these count against the identity's budget
/// (HOST_PROTOCOL.md §6). Malformed requests, unknown or expired challenges and the like cost the sender nothing, so
/// counting them would let anyone lock an identity out of signing in with a few requests (account ids are public).
fn is_guess(out: &HostResponse) -> bool {
    out.status == 400
        && out
            .body
            .as_deref()
            .and_then(|b| rootcard::json::parse_json(b).ok())
            .and_then(|v| v.as_object()?.get("error")?.as_str().map(|e| e == "bad_signature"))
            .unwrap_or(false)
}

/// Whether a request may make an identity homed here, so the registration mode decides it: `Some(None)` for a
/// registration, `Some(Some(account))` for an instance (an identity moving here, unless it is here already).
fn registration_gate(method: &str, relative: &str) -> Option<Option<String>> {
    if method != "POST" {
        return None;
    }
    if relative == "/id/register" {
        return Some(None);
    }
    let account = relative.strip_prefix("/id/")?.strip_suffix("/instance")?;
    (!account.is_empty() && !account.contains('/')).then(|| Some(account.to_string()))
}

/// Where the registration page checks an invite before the user makes a recovery card for it.
const INVITE_PATH: &str = "/invite";

/// `POST /invite` with the invite in the `Rootcard-Invite` header: 204 if a registration with it would be let in,
/// else 403 with the reason (`invite_required`, `invite_invalid`, `registration_closed`). Limited per address, so that
/// invites cannot be guessed here faster than at the registration itself.
fn invite_check(app: &App, peer: SocketAddr, method: &Method, headers: &HeaderMap) -> Response {
    if method != Method::POST {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        r.headers_mut().insert(header::ALLOW, HeaderValue::from_static("POST"));
        return r;
    }
    let address = client_address(&app.trust_proxy, peer, headers);
    if let Err(retry) = app.limiter.check(&INVITE, &address, None, now()) {
        let mut r = json_error(429, "rate_limited");
        if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    let invite = headers.get(registration::HEADER).and_then(|v| v.to_str().ok());
    match app.registration.check(invite) {
        Ok(()) => {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::NO_CONTENT;
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(code) => json_error(403, code),
    }
}

/// An answer of `rootcard_host` as an axum response, with the API's own CSP.
/// A storage failure (`500`) is answered as `{"error":"storage"}` only: `rootcard_host` puts the store's message in the
/// answer, and that text (SQLite errors, paths) stays in the log.
fn host_response(mut out: HostResponse) -> Response {
    if out.status == 500 {
        if let Some(b) = &out.body {
            eprintln!("storage error: {}", String::from_utf8_lossy(b));
        }
        out.body = Some(br#"{"error":"storage"}"#.to_vec());
    }
    let has_body = out.body.is_some();
    let mut r = Response::new(Body::from(out.body.unwrap_or_default()));
    *r.status_mut() = StatusCode::from_u16(out.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    if has_body {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    for (k, v) in out.headers {
        if let (Ok(k), Ok(v)) = (header::HeaderName::try_from(k), HeaderValue::from_str(&v)) {
            h.append(k, v);
        }
    }
    r
}

/// The configured base URL whose host is `host` (the request's `Host` header, compared without regard to ASCII case).
/// The site's base URLs are origins, so this is the origin the request arrived at, without trusting a scheme header.
fn origin_for<'a>(urls: &'a [String], host: &str) -> Option<&'a str> {
    urls.iter()
        .map(String::as_str)
        .find(|u| u.split_once("://").is_some_and(|(_, h)| h.eq_ignore_ascii_case(host)))
}

/// The host pointer `GET /.well-known/rootcard` ([HST-23], HOST_PROTOCOL.md §2): `{ "v": 1, "base", "api" }` naming this
/// origin, so a client given the bare domain resolves it to the base URL (here the origin itself).
fn host_pointer(app: &App, method: &Method, headers: &HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(origin) = origin_for(&app.host.config.urls, host) else {
        // As `well_known` answers when no address is on the origin.
        return json_error(404, "unknown_account");
    };
    let mut r = host_response(well_known(&app.host.config, origin));
    if method == Method::HEAD {
        *r.body_mut() = Body::empty();
    }
    r
}

/// `GET /.well-known/rootcard-link`: the operator's link token as text, readable by a check in any browser (CORS).
fn link_tokens(app: &App, method: &Method) -> Response {
    if method != Method::GET && method != Method::HEAD {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let body = if method == Method::HEAD {
        String::new()
    } else {
        app.link_tokens.clone().unwrap_or_default()
    };
    let mut r = Response::new(Body::from(body));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
    r
}

async fn site(app: &Arc<App>, method: &Method, path: &str, query: Option<&str>, headers: &HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    if path == "/stats.json" {
        let mut count = app.cards.load(Ordering::Relaxed);
        if count < 0 {
            // Before the sweeper's first count (its first tick is at start-up): count once.
            let a = app.clone();
            count = tokio::task::spawn_blocking(move || a.db.count().unwrap_or(0))
                .await
                .unwrap_or(0);
            app.cards.store(count, Ordering::Relaxed);
        }
        let mut r = Response::new(Body::from(format!("{{\"cards\":{count}}}")));
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        return r;
    }
    // The key tool is meant to be opened from the user's own disk (rootcard SPEC [PWR-6]): it is only ever downloaded
    // from here, never rendered, so this site never runs a page that asks for a recovery key.
    if let Some(page) = app.site.canonical_path(path) {
        let location = match query {
            Some(q) => format!("{page}?{q}"),
            None => page,
        };
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::MOVED_PERMANENTLY;
        if let Ok(v) = HeaderValue::from_str(&location) {
            r.headers_mut().insert(header::LOCATION, v);
        }
        return r;
    }
    // A home that leaves the `keytool` page out offers the file at neither address.
    let keytool = app.site.pages.iter().any(|p| p == "keytool");
    let download = path == "/download/rootcard-keytool.html" && keytool;
    let lookup = if download {
        app.site.find("/vendor/rootcard/keytool.html")
    } else {
        app.site
            .asset_for(path)
            .filter(|a| keytool || a.path != "/vendor/rootcard/keytool.html")
    };
    let (status, asset) = match lookup {
        // The not-found page is never found at an address of its own.
        Some(a) if a.path != "/404.html" => (StatusCode::OK, a),
        _ => match app.site.find("/404.html") {
            Some(a) => (StatusCode::NOT_FOUND, a),
            None => {
                let mut r = Response::new(Body::from("not found"));
                *r.status_mut() = StatusCode::NOT_FOUND;
                return r;
            }
        },
    };
    let attachment = download || (asset.path.starts_with("/vendor/") && asset.path.ends_with(".html"));
    let fresh = status == StatusCode::OK
        && headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|t| t.trim() == asset.etag));
    let mut r = if fresh || method == Method::HEAD {
        Response::new(Body::empty())
    } else {
        Response::new(Body::from(asset.body))
    };
    *r.status_mut() = if fresh { StatusCode::NOT_MODIFIED } else { status };
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.mime));
    h.insert(header::ETAG, HeaderValue::from_static(asset.etag));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let csp = match (LINK_PAGES.contains(&asset.path), pages::UNTRACKED.contains(&asset.path)) {
        (true, true) => CSP_LINKS,
        (true, false) => app.csp_links,
        (false, true) => CSP,
        (false, false) => app.csp,
    };
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    );
    if attachment {
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"rootcard-keytool.html\""),
        );
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every page, open registration: the site as this build serves it by default.
    fn full() -> Site {
        Site::new(&pages::select(None).expect("all"), Mode::Open, HOME_URL, None).expect("site")
    }

    #[test]
    fn api_paths() {
        assert!(is_api("/v0/host"));
        assert!(is_api("/v12"));
        assert!(!is_api("/verify"));
        assert!(!is_api("/v"));
        assert!(!is_api("/"));
    }

    #[test]
    fn asset_paths() {
        assert_eq!(full().asset_for("/").map(|a| a.path), Some("/index.html"));
        assert_eq!(full().asset_for("/create").map(|a| a.path), Some("/create.html"));
        assert!(full().asset_for("/_partials/header").is_none());
        assert!(full().asset_for("/../Cargo.toml").is_none());
    }

    #[test]
    fn canonical_paths() {
        assert_eq!(full().canonical_path("/create.html").as_deref(), Some("/create"));
        assert_eq!(full().canonical_path("/create/").as_deref(), Some("/create"));
        assert_eq!(full().canonical_path("/index.html").as_deref(), Some("/"));
        assert_eq!(full().canonical_path("/index").as_deref(), Some("/"));
        assert_eq!(full().canonical_path("/"), None);
        assert_eq!(full().canonical_path("/create"), None);
        assert_eq!(full().canonical_path("/404"), None);
        assert_eq!(full().canonical_path("/css/site.css"), None);
        assert_eq!(full().canonical_path("/vendor/rootcard/keytool.html"), None);
        assert_eq!(full().canonical_path("/nope.html"), None);
    }

    #[test]
    fn search_metadata() {
        // Every indexable page names its canonical URL and is in the sitemap; robots.txt points at the sitemap.
        let sitemap = std::str::from_utf8(full().find("/sitemap.xml").expect("sitemap").body).expect("utf-8");
        let create = std::str::from_utf8(full().find("/create.html").expect("create").body).expect("utf-8");
        assert!(create.contains(&format!("<link rel=\"canonical\" href=\"{HOME_URL}/create\">")));
        assert!(sitemap.contains(&format!("<loc>{HOME_URL}/</loc>")));
        assert!(sitemap.contains(&format!("<loc>{HOME_URL}/create</loc>")));
        assert!(!sitemap.contains("/404") && !sitemap.contains("/account") && !sitemap.contains("/vendor/"));
        let robots = std::str::from_utf8(full().find("/robots.txt").expect("robots").body).expect("utf-8");
        if robots.contains("Sitemap:") {
            assert!(robots.contains(&format!("Sitemap: {HOME_URL}/sitemap.xml")));
        }
    }

    #[test]
    fn home_applied() {
        // Every page is filled in for the home of this build: no placeholder is left but the one filled in at start
        // (`{{webpulse.id}}`), and the name appears.
        for a in assets::ASSETS
            .iter()
            .filter(|a| a.path.ends_with(".html") && !a.path.starts_with("/vendor/"))
        {
            let text = std::str::from_utf8(a.body)
                .expect("utf-8")
                .replace("{{webpulse.id}}", "");
            assert!(!text.contains("{{"), "{} has a placeholder left", a.path);
        }
        let index = std::str::from_utf8(full().find("/index.html").expect("index").body).expect("utf-8");
        assert!(index.contains(env!("ROOTCARD_HOME_NAME")));
        let config =
            std::str::from_utf8(full().find("/js/home-config.js").expect("home-config.js").body).expect("utf-8");
        assert!(config.contains(HOME_REALM) && config.contains(HOME_URL));
        assert!(full().find("/site.webmanifest").is_some());
    }

    #[test]
    fn proxy_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.1",
            "192.168.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_proxy_address(ip.parse().expect("ip")), "{ip}");
        }
        for ip in ["203.0.113.7", "2001:db8::1", "::ffff:203.0.113.7"] {
            assert!(!is_proxy_address(ip.parse().expect("ip")), "{ip}");
        }
    }

    fn answer(status: u16, error: &str) -> HostResponse {
        HostResponse {
            status,
            body: Some(format!("{{\"error\":\"{error}\"}}").into_bytes()),
            headers: Vec::new(),
        }
    }

    #[test]
    fn only_signatures_that_fail_are_guesses() {
        // A failed lock proof or login signature, checked after the challenge was taken, is a guess.
        assert!(is_guess(&answer(400, "bad_signature")));
        // Requests that cost nothing are not: `{}` (the lock-out of REVIEW-PLAN.md 1), unknown challenges, unknown
        // locks and accounts, rate limits.
        for (status, code) in [
            (400, "bad_field"),
            (400, "bad_json"),
            (400, "bad_locks"),
            (401, "challenge_unknown"),
            (401, "challenge_expired"),
            (404, "unknown_account"),
            (409, "stale_version"),
        ] {
            assert!(!is_guess(&answer(status, code)), "{code}");
        }
        let empty = HostResponse {
            status: 400,
            body: None,
            headers: Vec::new(),
        };
        assert!(!is_guess(&empty));
    }

    #[test]
    fn trusted_proxies() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().expect("ip");
        assert_eq!(TrustProxy::parse(None), Ok(TrustProxy::Off));
        assert_eq!(TrustProxy::parse(Some("1")), Ok(TrustProxy::Private));
        assert_eq!(TrustProxy::parse(Some("true")), Ok(TrustProxy::Private));
        for bad in ["yes", "10.0.0.0/33", "::1/129", "10.0.0.1,", "nginx"] {
            assert!(TrustProxy::parse(Some(bad)).is_err(), "{bad}");
        }
        let list = TrustProxy::parse(Some("127.0.0.1, 10.1.0.0/16,fd00::/8")).expect("list");
        for yes in ["127.0.0.1", "10.1.2.3", "::ffff:10.1.200.1", "fd12::1"] {
            assert!(list.trusts(ip(yes)), "{yes}");
        }
        for no in ["127.0.0.2", "10.2.0.1", "172.17.0.1", "fe80::1", "::1"] {
            assert!(!list.trusts(ip(no)), "{no}");
        }
        assert!(TrustProxy::Private.trusts(ip("172.17.0.1")));
        assert!(!TrustProxy::Off.trusts(ip("127.0.0.1")));
        let all = TrustProxy::parse(Some("0.0.0.0/0")).expect("all");
        assert!(all.trusts(ip("203.0.113.7")));
    }

    #[test]
    fn forwarded_addresses() {
        let proxy: SocketAddr = "127.0.0.1:5000".parse().expect("addr");
        let direct: SocketAddr = "203.0.113.9:5000".parse().expect("addr");
        let trust = TrustProxy::Private;
        let with = |lines: &[&str]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("x-forwarded-for", HeaderValue::from_str(l).expect("header"));
            }
            h
        };
        // The last entry of the last line: what the proxy appended.
        assert_eq!(client_address(&trust, proxy, &with(&["1.1.1.1, 2.2.2.2"])), "2.2.2.2");
        assert_eq!(
            client_address(&trust, proxy, &with(&["9.9.9.9", "1.1.1.1, 3.3.3.3"])),
            "3.3.3.3"
        );
        assert_eq!(client_address(&trust, proxy, &with(&["2001:db8::1"])), "2001:db8::1");
        // Anything that is not an address falls back to the peer, so it cannot become a fresh limiter key.
        for junk in ["", "junk", "[2001:db8::1]:443", "1.2.3.4:80", "1.1.1.1, nope"] {
            assert_eq!(client_address(&trust, proxy, &with(&[junk])), "127.0.0.1", "{junk}");
        }
        // Not from a trusted peer: the header is ignored.
        assert_eq!(client_address(&trust, direct, &with(&["1.1.1.1"])), "203.0.113.9");
        assert_eq!(
            client_address(&TrustProxy::Off, proxy, &with(&["1.1.1.1"])),
            "127.0.0.1"
        );
    }

    #[test]
    fn link_token_configured() {
        // A home.toml with a malformed operator_account must fail here, not only at start.
        let file = link_token_file().expect("operator_account");
        assert_eq!(file.is_some(), !OPERATOR_ACCOUNT.is_empty());
        for page in LINK_PAGES {
            assert!(full().find(page).is_some(), "{page}");
        }
    }

    #[test]
    fn storage_errors_are_not_shown() {
        let out = HostResponse {
            status: 500,
            body: Some(br#"{"error":"storage","message":"disk I/O error at /data/site.db"}"#.to_vec()),
            headers: Vec::new(),
        };
        let r = host_response(out);
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = body_bytes(r);
        assert_eq!(body, br#"{"error":"storage"}"#);
    }

    fn body_bytes(r: Response) -> Vec<u8> {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(axum::body::to_bytes(r.into_body(), 1 << 16))
            .expect("body")
            .to_vec()
    }

    #[test]
    fn pointer_origin() {
        let urls = vec!["https://rootcard.org".to_string(), "http://127.0.0.1:8080".to_string()];
        assert_eq!(origin_for(&urls, "RootCard.org"), Some("https://rootcard.org"));
        assert_eq!(origin_for(&urls, "127.0.0.1:8080"), Some("http://127.0.0.1:8080"));
        assert_eq!(origin_for(&urls, "127.0.0.1"), None);
        assert_eq!(origin_for(&urls, "evil.example"), None);
    }

    #[test]
    fn webpulse_policies() {
        let csp = with_webpulse(CSP);
        assert!(csp.contains("script-src 'self' https://track.webpulseanalytics.com;"));
        assert!(csp.contains("connect-src 'self' https://track.webpulseanalytics.com;"));
        let links = with_webpulse(CSP_LINKS);
        assert!(links.contains("script-src 'self' https://track.webpulseanalytics.com;"));
        assert!(links.contains("connect-src 'self' https:;"));
        assert!(!CSP.contains("webpulse") && !CSP_LINKS.contains("webpulse"));
    }
}
