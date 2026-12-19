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

Load `dist/` with Chrome's "Load unpacked" (chrome://extensions, Developer mode). Needs Chrome 127
or newer.

## Extension ID and the server's origin check

`manifest.json` carries a fixed public `key`, so the unpacked extension always has the ID
`djlnkfjpfogmpkploeglpnegkeffjnlf`. The key pair was generated once for this; the private key was
never kept or committed (it is only needed to sign a Chrome Web Store upload, which is not done).

The server refuses cross-site writes unless the origin is listed, so add the extension's origin
next to the site's own (the variable replaces the default list):

```sh
TERVON_ALLOWED_ORIGINS='["http://localhost:3000","http://127.0.0.1:3000","chrome-extension://djlnkfjpfogmpkploeglpnegkeffjnlf"]'
```

Known gap: the backend's origin check (`backend/tervon/api/csrf.py`) parses only `http` and `https`
origins, so today it refuses a `chrome-extension://` origin even when listed. It needs a small
backend change, verified in a real browser in the next step.

## Session cookie: open question

The popup sends every request with `credentials: "include"` so the `tervon_session` cookie
(SameSite=Lax) set by the demo session comes back on the analyze and result calls. Whether Chrome
sends that cookie from an extension page to the TERVON origin is not yet established; it is tested
in a real browser in the next step. Requests are made from the popup page, not the service worker,
so closing the popup stops a check in progress.

## Development

`src/registeredDomain.cases.json` is the backend's answer for a table of hosts; regenerate it from
`backend/` after updating the suffix list (`uv run python -c` with
`tervon.intake.domains.registered_domain` over the same hosts) so the test keeps both in step.

```sh
npm run lint && npm run typecheck && npm test && npm run build
```
