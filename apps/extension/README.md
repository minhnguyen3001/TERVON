# TERVON Chrome plug-in

A Manifest V3 extension that sends one web address (and, only if you ask, the page's form and link
structure) to a TERVON server for a phishing check, and shows the result in the same words as the
website.

## What it does and does not do

- Nothing runs on any page until you click the toolbar button or the context-menu item
  "Check this link with TERVON". No content scripts, no `<all_urls>`.
- Permissions: `activeTab`, `contextMenus`, `scripting`; `host_permissions` only for the TERVON
  server the extension was built for.
- The popup first shows a preview: the exact address that will be sent, the TERVON server address,
  and "Do not send private pages". The address is cleaned first: no `#fragment`, no
  `user:password@`, and query values that look like secrets become `[redacted]` (names are kept):
  24 or more token characters (`A-Z a-z 0-9 _ -`) that are not plain words, also with `=`/`%3D`
  padding or as a value-less pair; JWT-shaped values (three dot-separated parts); and slashed codes
  such as `4/0A...` (24 or more characters, never a value starting with a URL scheme). Only `http`
  and `https` pages can be sent, and at most 2048 characters (the server's limit).
- "Send address" sends only that address. "Also send the page's form and link structure" reads the
  current tab once (allowed by `activeTab`) and shows the exact JSON before you send it: forms
  (method, action scheme, whether the action is on the same registered domain, password field,
  field types), link counts and whether there is a hidden frame. Never the title, text or any URL.
  "Same registered domain" uses the same Public Suffix List file as the server
  (`backend/tervon/intake/public_suffix_list.dat`, bundled at build time) and the same algorithm;
  host names stay inside the extension, only the counts and yes/no answers are sent. The tab's
  address is read again before the page is read: if it changed since the preview, nothing is read.
- Results are drawn with text nodes only, never HTML.
- The anonymous demo session uses the dashboard's own proof-of-work solver
  (`apps/dashboard/src/lib/pow.ts`), bundled in, not a copy.

## Build and load

```sh
npm ci
TERVON_ORIGIN=http://localhost:3000 npm run build   # default origin; must be a bare http(s) origin
```

Load it unpacked (Chrome 127 or newer):

1. Open `chrome://extensions` and turn on "Developer mode" (top right).
2. Click "Load unpacked" and choose the `apps/extension/dist` folder.
3. Check that the card shows the ID `djlnkfjpfogmpkploeglpnegkeffjnlf`, then pin "TERVON link check"
   from the puzzle-piece menu.
4. Start the TERVON server with that ID in `TERVON_ALLOWED_ORIGINS` (below). After a rebuild,
   press the card's reload button.

Not published in the Chrome Web Store: that needs a developer account with a one-time
registration fee, and the owner has not decided on it.

## Extension ID and the server's origin check

`manifest.json` carries a fixed public `key`, so the unpacked extension always has the ID
`djlnkfjpfogmpkploeglpnegkeffjnlf`. The key pair was generated once for this; the private key was
never kept or committed (it is only needed to sign a Chrome Web Store upload, which is not done).

The server refuses cross-site writes unless the origin is listed, so add the extension's origin
next to the site's own (the variable replaces the default list):

```sh
TERVON_ALLOWED_ORIGINS='["http://localhost:3000","http://127.0.0.1:3000","chrome-extension://djlnkfjpfogmpkploeglpnegkeffjnlf"]'
```

Measured in Chromium (see "Browser test" below): with the ID listed, the extension's POSTs pass;
another extension's POSTs (from a copy of `dist/` without the fixed key, so a different ID) get
`403 {"detail":"Cross-site request refused"}`. Chrome sends the user's `tervon_session` cookie
with that other extension's requests too (measured), so this origin check is what stops it.

## Session cookie

The popup sends every request with `credentials: "include"`. Measured in Chromium 159 (Playwright's
build, new headless mode) against the Docker Compose stack: the demo session's `Set-Cookie`
(`tervon_session=...; HttpOnly; Max-Age=3600; Path=/; SameSite=lax`, no `Secure` on plain-http
localhost) is stored for the TERVON origin, and every
later analyze and result call from the popup carries it. The flow is: `POST /analyses` 401,
`GET /demo/challenge` 200, `POST /demo/session` 201, `POST /analyses` 202 with the cookie, then the
result polls with the cookie. (Why, as far as known and not tested separately: Chrome treats a
request from an extension page to a host the extension has host permission for as same-site.)
Requests are made from the
popup page, not the service worker, so closing the popup stops a check in progress.

## Browser test

`e2e/` loads the built `dist/` into Playwright's Chromium (own `package.json`, so `npm test` above
is unaffected) and drives it against a running TERVON stack. All pages are synthetic, on invented
`.test`/`.invalid` hosts served by a local server inside the test; nothing is fetched from the
internet. The toolbar click is CDP `Extensions.triggerAction` (needs
`--enable-unsafe-extension-debugging`; the test starts Chromium with it). Chrome's native context
menu cannot be clicked from Playwright, so that test checks the menu item exists and fires the
extension's real `contextMenus.onClicked` listener with a link.

From the repo root, with `POSTGRES_PASSWORD` and `TERVON_SERVER_SECRET` set (in `.env` or the shell):

```sh
TERVON_ALLOWED_ORIGINS='["http://localhost:3000","http://127.0.0.1:3000","chrome-extension://djlnkfjpfogmpkploeglpnegkeffjnlf"]' \
  docker compose up --build -d --wait
cd apps/extension && npm ci && TERVON_ORIGIN=http://localhost:3000 npm run build
cd e2e && npm ci && npx playwright install chromium && npm run e2e   # HEADED=1 shows the window
```

`TERVON_E2E_ORIGIN` overrides the server (default `http://localhost:3000`; build with the same
origin). One run uses one demo session and about five analyses of the server's per-client hourly
limits (10 and 20), so several runs in an hour, or a run right after the smoke test, can hit 429.

## Development

`src/registeredDomain.cases.json` is the backend's answer for a table of hosts; regenerate it from
`backend/` after updating the suffix list (`uv run python -c` with
`tervon.intake.domains.registered_domain` over the same hosts) so the test keeps both in step.

```sh
npm run lint && npm run typecheck && npm test && npm run build
```
