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
  `user:password@`, and any query value of 24 or more token characters (`A-Z a-z 0-9 _ -`) that is
  not a plain word becomes `[redacted]` (names are kept). Only `http` and `https` pages can be sent.
- "Send address" sends only that address. "Also send the page's form and link structure" reads the
  current tab once (allowed by `activeTab`) and shows the exact JSON before you send it: forms
  (method, action scheme, whether the action is on the same registered domain, password field,
  field types), link counts and whether there is a hidden frame. Never the title, text or any URL.
  "Same registered domain" uses the last two labels of the host (three under a short second level
  such as `co.uk`), not the full Public Suffix List the server uses.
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

```sh
npm run lint && npm run typecheck && npm test && npm run build
```
