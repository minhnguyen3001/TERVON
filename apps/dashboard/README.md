# TERVON dashboard

Next.js (App Router), TypeScript, Tailwind. Node version: `.nvmrc` in the repo root.

```sh
npm ci
npm run dev        # http://localhost:3000
npm run lint && npm run typecheck && npm test && npm run build
```

## Talking to the API

The browser only calls its own origin. `next.config.ts` rewrites `/api/v1/*` to the backend
at `TERVON_API_URL` (default `http://127.0.0.1:8000`). Next reads it at **build** time and
bakes it into the output, so the Docker image takes it as a build arg (`--build-arg
TERVON_API_URL=http://api:8000`, the Compose default); setting it only at run time has no effect.
The image uses `output: "standalone"` and runs `node server.js` as the unprivileged `node` user. In code, paths
are relative to `/api/v1`: `apiGet("/auth/me")`. The session is the backend's httpOnly
`tervon_session` cookie; nothing is kept in localStorage or sessionStorage.

Through the rewrite the backend sees the dashboard's `Origin` with its own `Host`, so its
cross-site write check refuses POSTs unless the dashboard origin is allowed. For local
development start the backend with:

```sh
TERVON_ALLOWED_ORIGINS='["http://localhost:3000"]'
```

(a JSON list; a bare URL fails to parse).

Live progress uses `EventSource` on `/api/v1/analyses/{id}/events` through the same rewrite.
`compress: false` in `next.config.ts` keeps `next start` from gzipping that stream (with gzip on,
every event arrived only when the stream closed). Upload limits shown on /analyze are copied
from the backend `Settings` defaults into `src/lib/limits.ts` (no endpoint exposes them yet); a
backend test fails if the two drift apart.

## Demo sessions

"Start demo session" / "Try the demo" fetches `/demo/challenge`, finds a nonce such that
`sha256(token + nonce)` has `difficulty_bits` leading zero bits (same rule as the backend's
`verify_pow`), in a Web Worker with a small built-in SHA-256, then posts `/demo/session`.

## Palette

Dark neutral base with one accent, defined as Tailwind theme tokens in `src/app/globals.css`.
WCAG contrast: text `fg` on `bg` 15.3:1, `muted` on `surface` 7.4:1, `accent` on `bg` 9.6:1,
`bg` label on `accent` button 9.6:1, `danger` on `surface` 7.2:1, `warn` on `surface` 9.3:1, form field border 3.7:1.
