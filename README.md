# TERVON

TERVON is a security analysis platform in an early stage of development. You submit a file,
a URL or some text. TERVON checks it, queues it, runs it through analysis engines in an
isolated process, and shows the findings and indicators (URLs, domains, IP addresses, hashes
and so on) in a web dashboard.

## Status

This is Phase 3 (phishing engine, codebase engine, Chrome plug-in and VS Code extension). It
runs on your own machine (Docker); there is no public TERVON site. It includes:

- the intake pipeline: upload and paste, type detection, safe archive handling, size and rate
  limits, a fair database queue and a worker that runs engines in an isolated child process
  (own user and network namespace, plus a seccomp filter the child installs on itself)
- the **phishing engine**: 26 fixed rules over links (12), emails and their HTML (10) and
  pasted-page structure (4). It reports a verdict in plain words; it never says "safe": when no
  rule matches it says "No rule matched" and lists what TERVON did not check
- the **indicator inventory** engine, which lists the indicators found in the input
- the **codebase** engine, which reads an uploaded repository zip (never runs it; a zip counts
  as a repository when, by member names only, it has a `.git` folder, a project file such as
  `package.json` or `pyproject.toml` at the top or under one top folder, or any file with a
  suffix the engine analyses, such as `.py`, `.js`, `.java`, `.c`, `.go`, `.php`, `.rb` or
  `.rs`, at any depth: so a zip holding any source file is checked as code, and TERVON does not
  check whether the files are malware), lists its files, looks for secrets written in its text
  files (8 secret rules: private keys, AWS, GitHub, Slack, Stripe and Google keys, JSON Web
  Tokens and passwords or keys assigned in code; shown masked) and runs 18 pattern rules on
  Python files (eval/exec, os.system, shell=True, pickle and marshal, yaml.load, SQL built from
  text, MD5/SHA-1, verify=False, debug=True, tempfile.mktemp, and the shared families below plus
  the random module in a function whose name has token, secret, password, nonce, salt or API key
  as a whole part, such as `csrf_token` or `makeToken`), 15 on JavaScript and TypeScript files
  (eval and new Function, child_process exec, innerHTML and document.write,
  dangerouslySetInnerHTML, SQL built from text, rejectUnauthorized off, Math.random for tokens,
  MD5/SHA-1, jwt.decode without verify or the `none` algorithm, and the shared families below;
  `.tsx`, `.vue` and `.svelte` files are not parsed), 14 on Java files (Runtime.exec, SQL built
  from text, ObjectInputStream, XML factories without DTDs turned off, MD5/SHA-1, DES/RC4/ECB
  ciphers, trust-all certificate and host name checks, java.util.Random, and the shared families
  below; classes are matched by name, import lines are not read), 12 on C and C++ files (gets,
  strcpy/strcat/stpcpy/wcscpy, sprintf/vsprintf, scanf/fscanf/sscanf `%s` with no width,
  system/popen and printf/fprintf/syslog formats not written out, tmpnam/tempnam/mktemp, OpenSSL
  MD4/MD5/SHA-1, `SSL_VERIFY_NONE` in a file that also connects as a client (it is the usual
  server setting; a connect call in another file is not looked for) and curl's
  VERIFYPEER/VERIFYHOST set to 0, and the shared families below; no rules yet for random numbers
  used as secrets or SQL built from strings in C and C++, or for deserialising untrusted data in
  JavaScript, TypeScript, Go, C and C++; functions are matched by name, macros are not expanded;
  a `.h` file is read as C++ when a `.cpp`, `.cc` or `.hpp` file is in the same folder, else as
  C), 13 on Go files (exec.Command with `sh -c` or `bash -c` on text not written out, Query/Exec
  with SQL built by `+` or fmt.Sprintf on any receiver, InsecureSkipVerify true, MD5/SHA-1,
  math/rand in a file that imports a `crypto/` package, every unsafe.Pointer, and the shared
  families below; imports are resolved, dot imports are not), 14 on PHP files (PHP mixed with
  HTML; eval, exec/system/passthru/shell_exec/popen/proc_open and backticks, unserialize without
  `'allowed_classes' => false`, include/require of a path holding a variable, mysqli_query,
  pg_query and `->query`/`->exec` with SQL joined by `.` or a `"..."` string holding a value,
  md5/sha1 on a value named `pass...`, curl VERIFYPEER/VERIFYHOST, `verify_peer` and Guzzle
  `'verify'` set to false, rand/mt_rand/uniqid in a function or assignment named like a token,
  openssl and mcrypt DES/RC4/Blowfish/ECB, and the shared families below except JSON Web Tokens;
  a value "not written out" holds a variable or a call; functions are matched by lower-case
  name, unqualified or with a leading `\`; `.phtml` templates are not parsed), 14 on Ruby files
  (eval with no receiver, on Kernel or a binding, and instance_eval, class_eval and module_eval,
  on code not written out, backticks, `%x`, system/exec/spawn, IO.popen and Open3 with one
  command string built from parts, Marshal.load (not the `Marshal.load(Marshal.dump(x))` deep
  copy), YAML.unsafe_load (plain YAML.load is safe by default since Ruby 3.1 and is not
  reported), where/order/find_by_sql/execute and the other Active Record and database query
  methods with SQL built from parts, VERIFY_NONE, verify_ssl/ssl_verify_peer/ssl_verifyhost set
  to false, and `verify: false` in Faraday's `ssl:` options or an HTTP client call's options,
  Digest::MD5 and SHA1, and the shared families below; "built from parts" means a `#{...}`
  interpolation of a variable or method call, or `+`, `%` or `<<` joining one; methods are
  matched by name, the receiver as written; ERB templates are not parsed; no rule yet for random
  numbers used as secrets in Ruby) and 12 on Rust files (every unsafe block, listed as INFO;
  Command::new of a shell such as sh, bash, cmd or powershell given `-c` or `/C` and then an
  argument not written out in the same call chain; sqlx query and query_as, diesel sql_query and
  the query/execute/prepare methods of rusqlite and postgres given a `format!` built from parts,
  also as `&format!(..)` or `.as_str()` (sqlx's `query!` macros are checked when the program is
  built and are not reported); danger_accept_invalid_certs or danger_accept_invalid_hostnames
  set to true and OpenSSL's `set_verify(SslVerifyMode::NONE)` in a file that also connects as a
  client; md5::compute, Md5 and Sha1 and MessageDigest::md5/sha1; and the shared families below;
  a value "not written out" holds a lower-case name or `self`; associated functions are matched
  by their path's last name and methods by name; macros are not expanded: only the strings and
  names in a macro's arguments are read, so code inside a macro call is not checked; use aliases
  are not resolved; no rule yet for random numbers used as secrets in Rust). The shared
  families, in each of those languages that has the construct, each with its own rule id per
  language: a server set to listen on every interface (`0.0.0.0` or `::` written out as the host
  or address, `INADDR_ANY` in C; INFO, since it is normal in containers), cross-origin access
  open to every origin (`"*"` in flask-cors, FastAPI/Starlette, the `cors` package, Spring's
  `@CrossOrigin` and `allowedOrigins`, rs/cors and gin-contrib/cors options, rack-cors `origins
  '*'`, tower-http `CorsLayer::permissive()` or `allow_origin(Any)`, actix-cors
  `allow_any_origin()`, or an `Access-Control-Allow-Origin: *` header; HIGH when credentials are
  turned on in the same call, object, annotation or call chain, in PHP, Ruby and Rust anywhere
  in the file, and always for actix-cors `Cors::permissive()` and tower-http
  `very_permissive()`, else LOW; a library's default with no origin written out is not
  reported), an old TLS or SSL version set (SSLv2/SSLv3/TLS 1.0/TLS 1.1; MEDIUM), weak ciphers
  (DES, triple DES, RC2, RC4, Blowfish and others, ECB mode; MEDIUM, Java's rule stays HIGH), a
  cookie's Secure or HttpOnly flag written out as false (MEDIUM) and JSON Web Tokens accepted
  without a signature (PyJWT `verify_signature: False` or `algorithms=["none"]`, jjwt unsecured
  parsing and auth0 `Algorithm.none()`, golang-jwt `SigningMethodNone`, ruby-jwt `JWT.decode`
  with verify false or `'none'`, jsonwebtoken `insecure_disable_signature_validation()`; HIGH;
  JavaScript keeps its existing rule). The listen, cross-origin, TLS-version and cookie rules
  are shown in the network category. In the string literals of those ten languages (only from
  the start of a string; comments, addresses later in a string and addresses built from parts
  are not read) 3 network rules look for clear-text addresses: `ftp://` and `telnet://` to a
  host that is not local (LOW; localhost, 127.x, `::1`, `0.0.0.0`, example.com/.org/.net and
  `.test`, `.local`, `.example`, `.invalid` and `.localhost` names are local), plain `http://`
  to such a host, other than schema names such as www.w3.org, XML parser feature names or an
  `xmlns` value (INFO), and private IPv4 addresses, 10/8, 172.16/12 and 192.168/16, as a whole
  string or an address's host (INFO). An `ftp://` or `telnet://` address in a file under a test,
  spec, fixture, example or docs folder, or in a Ruby test file (`*_spec.rb`, `*_test.rb`,
  `test_*.rb`), is listed as INFO (its `.test_path` twin), and so is PHP's rand, mt_rand or
  uniqid for a token there. It also lists the packages named in `requirements.txt` (lines pinned
  with `==`), `package.json` (dependencies and devDependencies), `go.mod` (require lines) and
  `pom.xml` (dependencies, version only when written out) as `package` indicators
  (`ecosystem:name@version`, at most 5,000 and 4 MB of names per repository, manifests up to 1
  MB; XML with a DTD is refused). This is an inventory only: the packages are not checked for
  known vulnerabilities. The rules table (`backend/tervon/engines/codebase/rules.py`) holds 138
  rule ids: these 123 security, secret and network rules, 11 `.test_path` twins (the same rule
  under test, spec, fixture, example or docs folders and in Ruby test files, listed as INFO) and
  4 `code.*` summaries (inventory, dependencies, nothing analysed, skipped). If the isolated
  codebase child crashes (for example by using more memory than it has), the worker runs a
  binary search over the file list in walk order (each probe runs the files up to a point; a
  crash narrows the search into that part), finds up to 8 files after which the child crashes
  and runs once more without them; they are not checked and are counted as `engine_crash` (at
  most 16 extra runs and twice the analysis timeout; past that the analysis fails as before).
  When a crash comes from many files together (memory used up over the walk), the file it stops
  on can be innocent: that file is then skipped and counted as `engine_crash` too, and the rest
  of the repository is analysed
- demo sessions (protected by a proof-of-work), accounts and API keys, synthetic samples, and a
  dashboard (Overview, Analyze, Samples, About) with a per-request Content-Security-Policy
- a **Chrome plug-in** (`apps/extension`) that sends one cleaned address, and only on request
  the page's form and link structure, for a check
- a **VS Code extension** (`apps/vscode`) that, only when you run "TERVON: Check workspace" and
  confirm the exact file list, sends the open folder (as a zip, honouring `.gitignore`; no `.git`,
  `node_modules`, links, binaries, unreadable files or files over 1 MB; at most 1,000 files and
  8 MB; files left out are counted in the preview) to the TERVON server in its
  `tervon.serverUrl` setting and shows the findings in the Problems panel. Run it in an Extension
  Development Host (see apps/vscode/README.md); it is not in the VS Code Marketplace

**No network detection engine and no code security rules for languages other than Python,
JavaScript, TypeScript, Java, C, C++, Go, PHP, Ruby and Rust exist yet.** The rules are
hand-written heuristics: they can miss real phishing, secrets or vulnerable code (the code rules
match one call as written, with Python, JavaScript and Go imports resolved and Java classes, C
and PHP functions and Ruby and Rust methods matched by name, do not follow values across lines
or files, do not expand C or Rust macros and miss renamed, indirect or unusually written calls)
and can flag legitimate pages, placeholder values or code that is fine in its context (for
example any java.util.Random, even where predictable numbers are fine; under test, spec,
fixture, example and docs folders, named so anywhere in the path, and in Ruby test files, it is
listed as INFO only; every strcpy and sprintf, whatever the sizes, also under `#if 0`; or every
unsafe.Pointer). TERVON makes no claims about detection accuracy or performance on real code;
the only measured numbers are those of the synthetic evaluation below.

## Do not upload private material

Do not upload real emails, credentials, source code or captures that you are not allowed to
share. Uploaded content is treated as untrusted: it is never executed, never fetched and never
logged, and the submitted file or text is deleted from the database as soon as its analysis
ends. The results can quote parts of it (links, addresses, short excerpts, the file name); demo
results are deleted when the demo session ends, 1 hour after it starts, and results of
registered accounts are not deleted automatically. Copies may remain briefly in database
storage (dead rows and the write-ahead log) until Postgres vacuums and checkpoints.

## Run it (Docker)

You need Docker with Compose v2.

```sh
cp .env.example .env
# Set POSTGRES_PASSWORD and TERVON_SERVER_SECRET in .env, each to the output of:
openssl rand -hex 32
docker compose up --build -d --wait
```

Then open http://localhost:3000 and click "Try the demo".

The stack has five services: `postgres`, `migrate` (applies the database migrations once),
`api`, `worker` and `dashboard`. Only the dashboard is published, on 127.0.0.1:3000. The
API, worker and database are on an internal network with no internet access, and no container
runs as root. The worker uses a custom seccomp profile (`deploy/seccomp-worker.json`): Docker's
default profile plus one rule that lets each engine child create its own empty network
namespace. On Linux hosts that block unprivileged user namespaces (for example Ubuntu 24.04
with AppArmor), allow them first:
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.

The stack serves plain HTTP on localhost. If you put TLS in front of it, set
`TERVON_COOKIE_SECURE=true` and add the public origin to `TERVON_ALLOWED_ORIGINS` in `.env`.

The dashboard sends a Content-Security-Policy with a fresh nonce on every page (no inline
scripts without it) and forbids being framed, so its pages are rendered per request.

Stop it with `docker compose down` (add `-v` to delete the database volume).

## Tests

```sh
# Backend: needs a PostgreSQL; set TERVON_DATABASE_URL. Strict isolation tests need Linux.
cd backend && uv sync --frozen && uv run ruff check . && uv run mypy tervon && uv run pytest
# Dashboard (Node version in .nvmrc)
cd apps/dashboard && npm ci && npm run lint && npm run typecheck && npm test && npm run build
# Script tests
uv run --project backend --frozen pytest scripts/test_check_release_age.py scripts/test_smoke_pow.py \
  scripts/test_eval_codebase.py
# Synthetic evaluation of the codebase rules (offline)
uv run --project backend python scripts/eval_codebase.py
# End-to-end, against the running Docker stack
python3 scripts/smoke_test.py
# VS Code extension (unit tests use a stub of the vscode module; needs python3)
cd apps/vscode && npm ci && npm run lint && npm run typecheck && npm test && npm run build
# VS Code extension in a real VS Code 1.150.0, against the running stack (see apps/vscode/README.md)
cd apps/vscode && npm run build && cd e2e && npm ci && npm run e2e
# Chrome plug-in in a real Chromium, against the running stack (see apps/extension/README.md)
cd apps/extension/e2e && npm ci && npx playwright install chromium && npm run e2e
```

The smoke test starts a demo session, analyzes every sample and checks that each analysis
succeeded with at least one finding and that no uploaded payload is left in the database. It
also checks that only the dashboard port is published and that cross-site and oversized
requests are refused. It uses `docker compose exec` and `docker compose ps`; the environment
variables listed at the top of the script override those commands.

### Synthetic evaluation of the codebase rules

`scripts/eval_codebase.py` runs the codebase engine on a **synthetic** corpus
(`backend/tests/engines/codebase/corpus/`): 751 short snippets written by hand for this
evaluation, not taken from any real project, at least 3 vulnerable and 3 clean (near-miss)
snippets for each of the 123 security, secret and network rules, and the same snippets
under a `tests/` folder for the 11 lowered `.test_path` twins. The snippets were written
together with the rules, so these numbers say how the rules behave on the shapes they were
written for, not how often they find real vulnerabilities. Measured on 2026-12-24:

- vulnerable snippets: 416, detected 402, missed 14 (the 42 PHP, 42 Ruby and 36 Rust snippets:
  all detected). Every miss is one of 13 extra snippets written in shapes the rules do not
  follow: 12 in shapes listed as limits in the rule notes (a SQL query built on an earlier line
  in Python, JavaScript and Go, `hashlib.new`, `session.verify = False`, `app.debug = True`,
  `spawn` with `shell: true`, `insertAdjacentHTML`, a StringBuilder query, ProcessBuilder with
  `sh -c`, `DigestUtils`, `crypto.MD5`) and a type-annotated assignment, `db_password: str =
  "..."`, which the generic secret rule misses (counted twice: the rule and its `.test_path`
  twin)
- clean snippets: 402, false hits 10 (none in the 42 PHP, 42 Ruby and 36 Rust snippets;
  sanitised HTML given to innerHTML and dangerouslySetInnerHTML, a filtered ObjectInputStream, a
  SQL table name from a constant, MD5 for an ETag, Math.random in a function named like a token,
  a code check for a private-key header and a URL path under a password-like name; the last two
  counted twice, twin included)
- 22.5 false positives per 1,000 functions on the clean corpus (8 findings in 355 functions,
  counted with tree-sitter; the 96 clean snippets added for the shared families and the 42 clean
  PHP, 42 clean Ruby and 36 clean Rust snippets gave none)
- a 1000-file, 49.8 MB synthetic repository made of whole repeats of the corpus snippets:
  14.36 s and 12.97 s wall (two runs, after the PHP rules were added; host load average
  4.5-6.5, a busy machine; 11.5-11.7 s before them at load 2.2-2.9), peak memory 95.8 MB, in
  the strict child (512 MB, 30 s), Linux arm64 in Docker on a Mac (x86 not measured). The
  engine hit its caps on this repository (`Skipped: finding_cap 10666, parse_error 139,
  rule_cap 106759, secret_cap 7167`; no deadline; the parse errors are the repeated `<?php`
  tags of the PHP snippets), so it is not a worst case. The synthetic worst cases in the engine
  tests (`backend/tests/engines/codebase/test_engine.py`) are slower; each was run on its own
  in the same child, and the slowest run is given (engine time, peak memory; measured after
  the Ruby rules were added, host load average 2.1-5.6, unless said): Go-heavy 19.7 s;
  Java-heavy 19.6 s (both about 93 MB); C/C++-heavy 22.0 s, 94.1 MB; JS/TS-heavy 21.9 s,
  94.0 MB; Python-heavy 19.6 s (19.7 s wall), 92.4 MB; PHP-heavy 21.6 s (21.7 s wall), 94.6 MB;
  Ruby-heavy 23.1 s (23.2 s wall), 95.0 MB; Rust-heavy 16.6 s (16.8 s wall), 95.2 MB (after
  the Rust rules were added, host load 2.3-3.0; 18.5 s at load 3.7 during development); the
  mixed repository of every language 17.1 s, 140.7 MB (15.7 s, 141.5 MB with Rust included);
  and 1000 Python files of about 49 KB that name every Python rule's trigger words and hold 68
  lines of addresses in string literals 22.5 s (22.8 s wall), 140.9 MB.
  Ruby-heavy and that last one are the closest to the engine's 25 s deadline (raised from 20 s
  when the shared families were added); on a slower or busier machine the files past it are
  counted as `deadline`. To reproduce the 1000-file figure, run the script on
  Linux in a container with the worker's settings, for example
  `docker run --rm --user 10001:10001 --security-opt no-new-privileges:true --security-opt seccomp=deploy/seccomp-worker.json --read-only --tmpfs /tmp -m 1g <image with backend dev dependencies> python scripts/eval_codebase.py`
  (the strict-child line prints the wall time, peak memory and skip counts)

### Development on macOS

Strict engine isolation needs Linux. To run the backend directly on macOS for development,
set `TERVON_ISOLATION_MODE=none`: engines then run without network isolation or a memory
limit, so use it only on your own machine and only with the samples. The Docker stack always
runs in strict mode.

## Limits

| Limit | Value |
| --- | --- |
| File size | 10 MB |
| Archive contents | 1,000 files, 50 MB uncompressed |
| Analysis time | 30 seconds per engine run (an analysis runs each matching engine) |
| Analyses per visitor | 20 per hour (per visitor only behind a trusted proxy, see below) |
| Demo data | deleted 1 hour after the demo session starts |
| Queued analyses | marked `expired` and their input deleted if no worker starts them within 1 hour |
| Codebase engine | 25 s deadline inside the 30 s child (512 MB); files over 1 MB not read; 300 findings kept per analysis (the rest counted); secrets looked for in the first 10,000 characters of a line |
| Codebase crash search | at most 16 extra runs, twice the analysis timeout and 8 skipped files |
| Dependency manifests | 1 MB each; 5,000 different packages and 4 MB of names per repository |
| VS Code extension | sends at most 1,000 files and 8 MB, no file over 1 MB |

In the Docker stack every browser request reaches the API through the dashboard. So all
visitors share one rate-limit identity (the dashboard's address). Limits count each visitor
separately only behind a reverse proxy that appends the client address to `X-Forwarded-For`,
with `TERVON_TRUSTED_PROXY_COUNT=1` set in `.env`.

Set `TERVON_REGISTRATION_ENABLED=false` in `.env` to close sign-up.

## Verdict

A finished analysis returns `verdict`, `verdict_summary` and `did_not_check`. The verdict is
computed from findings only, ignoring those of the indicator inventory (it lists, it never
judges): any HIGH or CRITICAL finding gives `dangerous`; otherwise any MEDIUM, or two or more
LOW, gives `suspicious`; otherwise `no_rule_matched`. It is null until the analysis has
succeeded. TERVON never calls anything safe: the clean result reads "No rule matched. TERVON
cannot prove something is safe.", and `did_not_check` always lists what was not examined.

A repository gets code wording instead: any HIGH or CRITICAL finding gives `findings`;
otherwise any MEDIUM or any single LOW finding gives `review` (a listed code finding never
sits beside "No rule matched"); otherwise `nothing_analysed` when no file in a language TERVON
parses (Python, JavaScript, TypeScript, Java, C, C++, Go) was parsed, else `no_rule_matched`.
Secrets are looked for in every text file and manifests are read either way, so a secret in a
repository of, say, `.tsx` or Ruby files still gives `findings` or `review`; with no finding
it says "Nothing was analysed" and "No source file in a supported language was analysed, so
TERVON can tell you little about this code.", never "No rule matched" alone, and lists what
TERVON did not check. For a repository the dashboard shows the code verdict with the listed findings counted by
severity, then (behind "Show details") the engine's summaries (findings with no file) and the
findings grouped by file, worst file first, each with its `path:line`, CWE and evidence as text.

## Samples and data

All samples are synthetic: they were written or generated for demonstration and contain no
real people, hosts, credentials or traffic. Every sample is labelled "Synthetic sample" in the
dashboard and `synthetic: true` in the API. The `repo-vulnerable` sample holds fake, obviously
invalid credentials and one deliberately vulnerable line each in Python, JavaScript, Java, C and
Go, every file marked as a synthetic sample; `repo-clean` is a small ordinary repository that
gives "No rule matched". The smoke test checks both (`findings` and `no_rule_matched`).

## Licence

MIT. See [LICENSE](LICENSE).
