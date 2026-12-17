# Review findings and fix plan

A review of this repository (2026-11-17, at commit `0da7ed7`), covering the Rust server, the browser code, the page content
and README, and a local build and run. The deployed rootcard.org was not reviewed (not reachable from the review
environment).

**Baseline:** `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked` (also with
`ROOTCARD_HOME=homes/example/home.toml`), `cargo build --locked`, `tests/browser/e2e.mjs` and `tests/browser/invite.mjs`
all pass. Security headers match the README; path traversal attempts answer 404.

Tick a box when the fix is merged. Line numbers refer to `0da7ed7`.

## Phase 1: server (security)

- [x] **1. Anyone can lock an identity out of signing in.** `src/main.rs:505-507` calls `limiter.failed()` for every
  non-2xx answer; `src/limits.rs:84-86` allows 10 `fetch` / 30 `challenge` / 30 `login` failures per identity per hour.
  Reproduced locally: 10 × `POST /v0/id/{account}/fetch` with body `{}` (400 each) make that identity's real `fetch`
  answer 429 for the rest of the hour. Account ids are public.
  *Fix:* count only real guesses (a bad signature after a consumed challenge), not 400s or unknown challenges; consider
  keying failures on (identity, address /64). Add a test.
  *Done:* only `bad_signature` counts (`is_guess` in `src/main.rs`): the host checks signatures only after it has taken
  the request's challenge, so each counted failure cost a challenge. Not keyed per address: a guesser with many
  addresses would get 10 guesses per hour from each. The remaining lock-out (10 wrong signatures an hour with fresh
  challenges) is rootcard's accepted risk AR8.
- [x] **2. `X-Forwarded-For` can be spoofed.** `src/main.rs:369-380` reads only the first header line and does not parse the
  value as an IP; `Dockerfile:17` turns `ROOTCARD_SITE_TRUST_PROXY=1` on and any private peer is trusted, which
  includes docker-proxy (`172.17.0.1`). Junk values become fresh limiter keys; `[v6]:port` escapes /64 grouping.
  *Fix:* take the last entry across `get_all(...)`, require `IpAddr`, otherwise use the peer; make trusted proxy
  addresses explicit config rather than "any private address".
  *Done:* the last entry over all header lines, parsed as an IP address, else the peer. `ROOTCARD_SITE_TRUST_PROXY`
  also takes a list of addresses and networks. `1` still means any private address, and the `Dockerfile` keeps `1`,
  because the proxy's address depends on the deployment. Whether rootcard.org should name it is the owner's call.
- [x] **3. Memory exhaustion through request bodies.** `OPTIONS` has no limit (`src/limits.rs:92`), and every method's
  body (up to `MAX_BODY` = 6 MiB) is read and copied (`src/main.rs:462`, `:479`). No concurrency limit, no body read
  timeout.
  *Fix:* don't read bodies for `GET`/`HEAD`/`OPTIONS` (or cap them small); give `options` an address limit; add a
  concurrency limit and a read timeout.
  *Done:* `GET`, `HEAD` and `OPTIONS` bodies are not read; `OPTIONS` is limited to 120 a minute per address; at most
  32 API requests are read and handled at once (`503 busy` beyond that); a body must arrive within 20 s (`408`); the
  body is moved, not copied, into the host request.

## Phase 2: browser code

- [x] **4. The recovery card stays on the page.** `web/js/create.js:174-184` (`startOver`) and the success path after
  `:205` leave the card in `#cardText`, `#printArea` and `reg`. Ctrl+P afterwards prints the secret recovery card.
  *Fix:* clear both elements and set `reg = null` after registration and in `startOver()`.
  *Done:* `clearCard()` after registration and in `startOver()`; `tests/browser/e2e.mjs` checks it (it fails on the old page).
- [x] **5. A dead worker hangs the page.** `web/js/common.js:184-187`: `onerror` rejects pending calls but keeps the worker,
  so later `work()` calls never settle.
  *Fix:* `worker.terminate(); worker = undefined;` in `onerror`; optionally a timeout.
  *Done:* the worker is terminated and dropped, so the next call starts a new one.
- [x] **6. Activate can run twice.** `web/js/create.js:158-163`, `:187-189`: `#saved` stays live during `busy`, so
  untick/retick re-enables Activate while Argon2id runs and a second registration is built. (Not fully traced.)
  *Fix:* an in-flight flag checked by `updateActivate`, or disable `#saved` in `busy`.
  *Done:* an `activating` flag keeps Activate disabled until the run ends; a second click returns at once.
- [x] **7. Card page: a slow lookup overwrites a proof result.** `web/js/card.js:319-341`, `show()` at `:196-252`: the
  stamp disappears while `#proofStatus` still says valid.
  *Fix:* one run counter for lookup and proof, checked after every await (also inside `show()`).
  *Done:* lookups take a run number too, and `show()` checks it after fetching the profile.
- [x] **8. Invite accepted from the query string.** `web/js/create.js:28` falls back to `?invite=`, which reaches server
  and proxy logs; the README promises `#invite=` only.
  *Fix:* drop the query-string fallback.
  *Done:* only `#invite=` is read.

## Phase 3: content and docs

- [x] **9. Misleading FAQ on linking.** `web/index.html:119-121` implies services cannot link accounts; every service sees
  the same account id and handle (`developers.html:38`).
  *Fix:* say so; separate identities for accounts that must not be linked.
  *Done:* the FAQ says every service sees the same id and handle, and points to separate identities.
- [x] **10. The account file goes stale.** `create.html:86-88`, `index.html:113-114`, `policy.html:192` say the account
  file plus the recovery card "moves everything".
  *Fix:* say to download a fresh account file after each change (and which password opens it); repeat on `/account`.
  *Done:* `create.html`, `index.html`, `policy.html` and `/account` say to download a new file after each change, and what opens it.
- [x] **11. Copy that is wrong for invite-only and closed homes.** "Use the key tool to move here" (`keytool.html:180-181`,
  `account.html:48-50`) fails there (README:113-114). "Public home" in `index.html:4-5`, `policy.html:5`, `:14`,
  `developers.html:25-26`, `_partials/head.html:11`.
  *Fix:* `<!--#if open-->` markers, or neutral wording.
  *Done:* "public" only with `<!--#if open-->`; moving here says, by mode, that the key tool cannot send an invite or that the home takes none.
- [x] **12. Links to left-out pages remain.** README:121 says left-out pages are dropped from other pages' links, but
  unmarked links exist: `/keytool` (`account.html:46`, `:219`, `policy.html:178`), `/account` (`policy.html:176`,
  `create.html:90`), `/card` (`create.html:92`, `account.html:78`, `:117`, `:201`, `developers.html:42`, `:152`).
  The test `closed_minimal_site` (`src/pages.rs:231`) only checks `/create`, `/developers`, `/rootcard`.
  *Fix:* add markers; extend the test to every page that can be left out.
  *Done:* every link to a page that can be left out is in a marker (with `&` for two flags, `src/cond.rs`), and the test `no_link_to_a_page_left_out` leaves out each page in turn, in every mode.
- [x] **13. "Run your own home" is missing steps** (README:43-76): register first, then set `operator` /
  `operator_account` and rebuild; a `docker run` example (`-p`, `-v /data`, reverse proxy/TLS, DNS); override
  `ROOTCARD_SITE_URLS` to test locally; replace `og.png`.
  *Done:* README "Step by step": DNS and TLS, a placeholder operator, `docker run` with `/data`, the operator identity and a rebuild, `og.png`, `ROOTCARD_SITE_URLS` locally.
- [x] **14.** `index.html:112-114`: say plainly that without the recovery card the identity is lost when the home goes away.
  *Done:* in the FAQ answer about the home going away.

## Phase 4: low

Server and build:
- [x] Storage error text reaches clients (`host_response`, `src/main.rs:566`): return `{"error":"storage"}`, log the detail.
  Done: a `500` answers `{"error":"storage"}` only and the host's message goes to the log (test
  `storage_errors_are_not_shown`). `rootcard-host` itself still puts the message in its answer; worth fixing there.
- [x] A poisoned limiter mutex disables all limits (`src/limits.rs:108-110`): use `unwrap_or_else(|e| e.into_inner())`.
  Done in `check`, `failed` and `sweep`.
- [x] The database and WAL files are created with the umask (`src/store.rs:67-69`): create with 0600. Consider
  `synchronous = FULL` (`store.rs:20`). Done: `Db::open` creates the file 0600 first and SQLite gives `-wal` and
  `-shm` the same mode (test `files_are_private`); `synchronous = FULL`.
- [x] The invite compare returns early on length (`src/registration.rs:55-57`): compare SHA-256 digests. Done.
- [x] Overlay pages in subdirectories are dropped from the sitemap (`src/pages.rs:176-188`); `foo/index.html` canonical
  `/foo` is a 404. Done: subdirectory pages stay in the sitemap (test), `/foo` serves `foo/index.html` and
  `/foo/index` redirects to `/foo`.
- [x] With `keytool` left out, `/download/rootcard-keytool.html` is still served (`src/main.rs:683-686`). Done, and
  `/vendor/rootcard/keytool.html` is not served then either.
- [x] `.dockerignore` does not exclude `invites.txt`; base images pinned by tag, not digest; CI toolchain follows
  `stable`; `actions/checkout` without `persist-credentials: false`. Done: `.dockerignore` also drops `*.key`;
  both base images by digest; CI on Rust 1.95 (as the Dockerfile and `rust-version`); checkout v7.0.1 without
  persisted credentials.

Browser:
- [x] Secrets cloned into the worker are never wiped (`account.js:69`, `:588`, `worker.js:296-302`). Done: the worker
  overwrites every byte array of its copies of the arguments and the result once the answer is posted.
- [x] An auto-filled challenge stays and marks a later valid proof invalid (`card.js:530-536`).
- [x] A proof sent with another identity's log is stamped on that identity's card (`card.js:169-191`).
- [x] "Print" counts as saved even if cancelled (`create.js:169-173`). Done: after printing the user confirms with
  "The card printed", since a browser does not say whether printing was cancelled.
- [x] Link check results are cached by link, not account (`account.js:326`, `:376-378`).
- [x] "Check all links" swallows non-`RootcardError` errors (`card.js:289-306`).
- [x] `tilt()` adds listeners on every `show()` (`account.js:198`).

Accessibility:
- [x] Focus is lost on step changes and sign-in/out (`create.js:67-77`, `account.js:113`, `:156`).
- [x] `<label>` without a control (`account.html:119`).
- [x] Tabs lack `aria-controls` / `role="tabpanel"` (`account.html:63-69`).
- [x] `aria-label` on a plain `<div>` (`index.html:33`).
- [x] `<h4>` in the footer skips levels.
- [x] Empty `<p>` spacers.

Text:
- [x] The README route table lacks `POST /invite`, `/stats.json`, `/sitemap.xml`, `/download/…`; `Hexagon#DNTT` is
  hardcoded at README:36 (the handle is fixed since; the routes are still open).
- [x] Overclaims: "no server can … lock you out" (`index.html:5`, now "no server can steal or reset", which a server
  serving the page's script could break; reworded to "no server stores or can reset"); "Closing the tab signs you out" (`account.html:59`;
  the server session lives up to 24 h).
- [x] `policy.html` "What is stored" omits the invites file.
- [x] "Run your own host" vs "home" (`developers.html:23`); "like on any home" → "as" (`developers.html:78`,
  `policy.html:187-189`).
- [x] The `/card` description says "any rootcard ID card" but the body says identities homed here.

## Checked and fine

- XSS: values go through `textContent`.
- CSP: no inline script or style.
- Proofs: an invalid proof cannot show as valid.
- SQL: queries are parameterized.
- Registration: the gate cannot be bypassed by path tricks.
- Files: the host key and invites file are created 0600.
- Docker: the container runs as non-root.
- Versions: 0.3.5 everywhere (0.3.6 since, with `curve25519-dalek` 5.1.0 for RUSTSEC-2026-0620).
