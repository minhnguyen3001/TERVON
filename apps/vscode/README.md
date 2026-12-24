# TERVON VS Code extension

Sends the open folder to your TERVON server for a codebase check, only when you run the
command **TERVON: Check workspace** and confirm, and shows the findings in the Problems panel.

## What it does and does not do

- Nothing runs until you run the command: the only activation event is
  `onCommand:tervon.checkWorkspace` (no `*`, no `onStartupFinished`).
- It collects the files of the first workspace folder (local folders only), then shows a modal
  dialog with the number of files, their total size, the server address, "Do not send private
  code" and every path that will be sent. "Show file list" opens the same list in an unsaved
  editor (a long list can be cut in the dialog), then asks again. Nothing is sent unless you
  choose "Send". The bytes read for the preview are the bytes sent.
- Left out: `.git` and `node_modules` folders (at any depth), files and folders ignored by
  `.gitignore` files, symbolic links and special files, binary files (a NUL byte in the first
  8,000 bytes, git's own test), files over 1 MB, and files past 8 MB in total or past 1,000 files
  (the server's archive limit). The dialog says how many files were left out; files inside
  ignored folders are not walked and not counted.
- The only server ever contacted is the origin in the setting `tervon.serverUrl` (default
  `http://localhost:3000`, the Docker stack's dashboard, which forwards `/api/v1` to the API). It
  must be a bare `http` or `https` origin; anything else sends nothing. Redirects are refused, so
  the upload cannot be sent on to another address.
- It starts an anonymous demo session with the dashboard's own proof-of-work solver
  (`apps/dashboard/src/lib/pow.ts`, bundled in, not a copy). VS Code's `fetch` has no cookie jar:
  the `tervon_session` cookie is kept in memory for this one check, sent back only to the same
  origin, and never stored or logged. Each check starts a new demo session. The server does not
  check an `Origin` here: Node's `fetch` sends none, and the server's cross-site check only
  applies to browsers.
- The files are sent as one zip (`workspace.zip`, written with `node:zlib`, no zip library). The
  server treats it as a repository when it holds a project file (for example `package.json`)
  near the top or any file the codebase engine analyses (`.py`, `.js`, `.ts`, `.java`, `.c`,
  `.cpp`, `.go` and the like). Otherwise, for example a folder of only text and images, the
  notification warns that no code rules ran.
- Findings become Problems-panel entries: CRITICAL and HIGH as errors, MEDIUM as warnings, LOW and
  INFO as information; the message is the finding's plain-words text (fixed wording from the
  server's rules table, never the matched code), the code is the rule ID, and the lines are the
  finding's `line_start` to `line_end`. A finding is placed only on a file that was sent; findings
  with no file (summaries such as `code.inventory`) and any other path are counted by severity in
  the "TERVON" output channel. The output channel holds fixed words and counts only: never file
  contents, paths, evidence or the cookie. It also lists what TERVON did not check.

## .gitignore support

Supported: the root `.gitignore` and nested `.gitignore` files (their rules apply below their
folder and come after the parent's), comments, blank lines, `!` negation (last match wins),
trailing `/` for folders only, anchoring by a leading or inner `/`, `*`, `?`, `**` (leading
`**/`, trailing `/**`, inner `/**/`), `[...]` classes (`[!...]` negates) and `\` escapes.

Not supported: `.git/info/exclude`, the global `core.excludesFile`, and exact handling of
trailing spaces escaped with `\`. As in git, a file cannot be re-included with `!` when a parent
folder is ignored (ignored folders are not walked). When in doubt, check the file list in the
preview before you send.

## Build and run

Needs the Node version in the repository's `.nvmrc` and VS Code 1.146 or newer.

```sh
cd apps/vscode
npm ci
npm run lint && npm run typecheck && npm test && npm run build   # dist/extension.cjs
```

Run it in an Extension Development Host (no `.vsix` package is built or published):

```sh
code --extensionDevelopmentPath="$PWD" /path/to/the/project/to/check
```

Then run **TERVON: Check workspace** from the Command Palette. Start the TERVON stack first
(`docker compose up --build -d --wait` in the repository root), or set `tervon.serverUrl` to your
own server. Not in the VS Code Marketplace.

The unit tests run without VS Code: `vscode` is replaced by a small stub
(`src/test/vscode.ts`) and `fetch` by a stub server. The zip tests read the archive with Python's
`zipfile` (the backend's reader), so `python3` must be on the `PATH`.

## End-to-end tests in a real VS Code

`e2e/` runs the built extension in a real VS Code against a running TERVON stack. It downloads
VS Code 1.150.0 (an exact version, so runs are reproducible) from Microsoft's update server into
`e2e/.vscode-test/` (git-ignored); nothing else is fetched. The workspace is synthetic: a
temporary folder with one `eval` line and the fake AWS documentation key the samples use.

```sh
# in the repository root: a stack with throwaway secrets
umask 077; printf 'POSTGRES_PASSWORD=%s\nTERVON_SERVER_SECRET=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > /tmp/tervon-e2e.env
docker compose -p tervon-e2e --env-file /tmp/tervon-e2e.env up --build -d --wait
cd apps/vscode && npm ci && npm run build
cd e2e && npm ci && npm run e2e          # on Linux without a display: xvfb-run -a npm run e2e
docker compose -p tervon-e2e down -v && rm /tmp/tervon-e2e.env   # removes only this project's data
```

`TERVON_E2E_ORIGIN` points the tests at another stack (default `http://localhost:3000`). The
tests:

- `test_cancel_at_preview_sends_nothing`: the extension is not active before the command; the
  command activates it and shows the preview with the exact count, size, server and "Do not send
  private code" and both file paths; on cancel, the request log is empty.
- `test_command_uploads_workspace_and_shows_diagnostics`: on Send, the Problems panel gets
  `py.eval_exec` on `jobs.py` line 5 and `secret.aws_access_key` on `config.py` line 2, as errors.
- `test_secret_masked_in_diagnostics`: no diagnostic (message, code, related information) and no
  notification holds the key.

The request log is a small counting proxy inside the test: `tervon.serverUrl` is set to it, and
it forwards to the stack. VS Code refuses to show dialogs in a test run, so the test replaces
`vscode.window.showWarningMessage` (and the other message functions) in the test only and
answers Send or cancel; the extension has no test switch. Each run starts at most one demo
session (the server allows 10 an hour per client).
