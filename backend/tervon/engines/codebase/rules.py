"""The single table of codebase rule ids, severities and fixed plain-words text.

The runner pins every codebase finding to this table by rule id (tervon.workers.runner._trusted):
the isolated child only picks the rule, the location and the evidence. Text here is fixed
vocabulary, never built from the analysed code. Security rules are added by later tasks; the
`code.*` summaries are the engine's own INFO findings (their counts go in the evidence).
"""

from typing import NamedTuple

from tervon.engines.base import Severity


class Rule(NamedTuple):
    severity: Severity
    cwe: str | None
    category: str
    explanation: str
    remediation: str
    plain: str


_SUMMARY_FIX = "No action needed; this is a summary of what TERVON read."

RULES: dict[str, Rule] = {
    "code.inventory": Rule(
        Severity.INFO,
        None,
        "code",
        "Files TERVON found in the repository, counted by kind.",
        _SUMMARY_FIX,
        "TERVON counted the files in this repository by kind.",
    ),
    "code.nothing_analysed": Rule(
        Severity.INFO,
        None,
        "code",
        "The repository had no source file in a supported language that TERVON could read "
        "within its limits.",
        _SUMMARY_FIX,
        "No source file in a supported language was analysed, so TERVON can tell you little "
        "about this code.",
    ),
    "code.dependencies": Rule(
        Severity.INFO,
        None,
        "code",
        "An inventory of the packages named in the repository's dependency manifests "
        "(requirements.txt lines pinned with ==, package.json dependencies and devDependencies, "
        "go.mod require lines, pom.xml dependencies). Counts by ecosystem are in the evidence; "
        "each package is listed as a package indicator with its version as written, when there "
        "is one. It says nothing about the packages themselves.",
        _SUMMARY_FIX,
        "TERVON made an inventory of the packages this repository names in its dependency "
        "files. It is a list only, not a check of those packages.",
    ),
    "code.truncated": Rule(
        Severity.INFO,
        None,
        "code",
        "Some files were skipped or only partly read. Counts are in the evidence, by reason: "
        "vendor and minified files (not read); deadline, file_too_large and parse_limit files "
        "(past a time, size or parse limit; deadline also counts a file whose rules were "
        "stopped); parse_error files (read with syntax errors; rules ran on the parts that "
        "parsed); long_line lines (scanned for secrets only in their first 10,000 characters); "
        "secret_cap possible secrets (matches in one file past the per-file limit, never "
        "examined, so some may be secrets); rule_cap matches (matches of one code rule in one "
        "file past its limit of 20 findings or 1,000 matches looked at, or nested too deep to "
        "check, never examined, so some may be findings); import_cap names (imported names past "
        "the first 2,000 in braces in one JavaScript or TypeScript file, or Go imports past the "
        "first 2,000 in one file or with a path over 200 bytes, not resolved, so calls through "
        "them, and for math/rand a crypto/ import, may be missed); too_deep files (files with "
        "code nested more than 60,000 levels deep; the code rules did not check that deeper "
        "code, the rest of the file was checked); manifest_too_large files (dependency manifests "
        "over 1 MB, their packages not read); manifest_error files (dependency manifests that "
        "could not be read, or XML manifests that declare a DTD or entities, which TERVON "
        "refuses to parse; their packages not read); package_cap packages (package entries past "
        "the first 5,000 different packages in the repository, not listed); package_bytes "
        "packages (packages not listed because the listed names and versions reached 4 MB as "
        "TERVON sends them, which long or non-Latin names can reach first); engine_crash files "
        "(files that made the analyser stop when it read them, so TERVON ran again without them; "
        "they were not checked at all); finding_cap findings (found but not listed, past the "
        "limit of listed "
        "findings).",
        _SUMMARY_FIX,
        "TERVON did not fully check some files or lines, or did not list every finding: some "
        "parts were past a size, time or count limit.",
    ),
}


_SECRET_FIX = (
    "Treat it as exposed: revoke or rotate it, remove it from the code and its history, and load "
    "it at run time from a secret store or an environment variable."
)


def _secret(severity: Severity, what: str, cwe: str = "CWE-798") -> Rule:
    return Rule(
        severity,
        cwe,
        "secrets",
        f"What looks like {what} is written in the file. Anyone who can read the repository, "
        "or any copy of it, can use it. TERVON did not test whether it works.",
        _SECRET_FIX,
        f"TERVON found what looks like {what} written in the code.",
    )


_SECRETS = {
    "secret.private_key": _secret(Severity.CRITICAL, "a private key", "CWE-321"),
    "secret.aws_access_key": _secret(Severity.HIGH, "an AWS access key"),
    "secret.github_token": _secret(Severity.HIGH, "a GitHub token"),
    "secret.slack_token": _secret(Severity.HIGH, "a Slack token"),
    "secret.stripe_key": _secret(Severity.HIGH, "a live Stripe secret key"),
    "secret.google_api_key": _secret(Severity.HIGH, "a Google API key"),
    "secret.jwt": _secret(Severity.MEDIUM, "a JSON Web Token"),
    "secret.generic_assignment": _secret(
        Severity.MEDIUM, "a password, token or API key set to a fixed value"
    ),
}
_ONE_LOWER = dict(zip(list(Severity)[1:], list(Severity)[:-1], strict=True))
_IN_TEST_PATH = (
    " It is in a test, spec, fixture, example or docs folder or a Ruby test file, so it may be"
    " a placeholder."
)

RULES |= _SECRETS
# The lowered twin the engine picks for a file under a test, spec, fixture, example or docs
# folder or a Ruby test file (secrets.py in_test_path adds the suffix); pinned like any other rule.
RULES |= {
    f"{rule_id}.test_path": rule._replace(
        severity=_ONE_LOWER[rule.severity], plain=rule.plain + _IN_TEST_PATH
    )
    for rule_id, rule in _SECRETS.items()
}


_PY_LIMITS = (
    " TERVON matches the call as written in one line of Python, with the file's imports "
    "resolved; it does not follow values across lines or files, renamed functions or indirect "
    "calls, and it did not run the code."
)


_JS_LIMITS = (
    " TERVON matches each call or assignment as written in the JavaScript or TypeScript syntax "
    "tree, with the file's require and import lines resolved; it does not follow values across "
    "statements or files, renamed or indirect calls, and it did not run the code."
)


def _code(
    severity: Severity,
    cwe: str,
    explanation: str,
    remediation: str,
    plain: str,
    limits: str = _PY_LIMITS,
) -> Rule:
    return Rule(severity, cwe, "code", explanation + limits, remediation, plain)


def _js(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _JS_LIMITS)


RULES |= {
    "py.eval_exec": _code(
        Severity.HIGH,
        "CWE-95",
        "eval or exec is called on text that is not written out in full in the call (a name, "
        "an expression or a formatted string; TERVON does not check what a name holds). If "
        "any part of that value "
        "comes from outside, an attacker can run their own Python code.",
        "Do not run text as code. Parse the data you need (for example with json or "
        "ast.literal_eval) or map allowed names to functions.",
        "TERVON found code that runs text as Python code, where the text is not written out in "
        "full in the call.",
    ),
    "py.os_system": _code(
        Severity.HIGH,
        "CWE-78",
        "os.system or os.popen runs a command line that is not written out in full in the call "
        "(a name, an expression or a formatted string; TERVON does not check what a name "
        "holds). "
        "If any part of it comes from outside, an attacker can add their own commands.",
        "Run the program with subprocess and a list of arguments, without a shell, and check "
        "every argument against what you expect.",
        "TERVON found code that runs a system command that is not written out in full in the call.",
    ),
    "py.subprocess_shell": _code(
        Severity.HIGH,
        "CWE-78",
        "A command is run through the shell (shell=True) and the command is not written out in "
        "full in the call (TERVON does not check what a name holds). "
        "If any part of it comes from outside, an attacker can add their own commands.",
        "Pass the command as a list of arguments without shell=True, and check every argument "
        "against what you expect.",
        "TERVON found code that runs a command through the system shell, where the command is "
        "not written out in full in the call.",
    ),
    "py.pickle_load": _code(
        Severity.HIGH,
        "CWE-502",
        "pickle or marshal reads data that is not fixed in the code. Loading pickle data from "
        "an untrusted source can run an attacker's code; marshal is not meant for untrusted "
        "data either.",
        "Use a data-only format such as JSON for anything that can come from outside, or sign "
        "the data and check the signature before loading it.",
        "TERVON found code that loads pickle or marshal data, which can run code if the data "
        "comes from an attacker.",
    ),
    "py.yaml_unsafe_load": _code(
        Severity.HIGH,
        "CWE-502",
        "yaml.load or yaml.unsafe_load is called without yaml.SafeLoader, yaml.CSafeLoader or "
        "yaml.BaseLoader. Other loaders can build arbitrary Python objects from the document, "
        "which can run an attacker's code. (PyYAML 6 refuses yaml.load without a Loader; older "
        "versions accept it.)",
        "Use yaml.safe_load, or pass Loader=yaml.SafeLoader.",
        "TERVON found code that reads YAML in a way that can create any Python object.",
    ),
    "py.sql_concat": _code(
        Severity.HIGH,
        "CWE-89",
        "The first argument of a method named execute, executemany or executescript (on any "
        "object, usually a database cursor) is built by joining text (+, %, an f-string or "
        ".format). If any part comes from outside, an attacker can change the query.",
        "Use placeholders and pass the values separately, for example "
        'cursor.execute("SELECT ... WHERE id = %s", (value,)).',
        "TERVON found what looks like a database query built by joining text, which can allow "
        "SQL injection.",
    ),
    "py.weak_hash": _code(
        Severity.MEDIUM,
        "CWE-327",
        "hashlib.md5 or hashlib.sha1 is used. Both are broken for security uses such as "
        "passwords, signatures or integrity checks. Calls marked usedforsecurity=False are not "
        "reported.",
        "Use hashlib.sha256 or stronger; for passwords use a password hash such as "
        "hashlib.scrypt, bcrypt or argon2.",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "py.tls_verify_off": _code(
        Severity.HIGH,
        "CWE-295",
        "A call passes verify=False, which usually turns off checking of the server's TLS "
        "certificate. Anyone on the network path can then read or change the traffic.",
        "Remove verify=False. For a private certificate authority, pass the path of its "
        "certificate bundle as verify.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
    "py.flask_debug": _code(
        Severity.MEDIUM,
        "CWE-489",
        "A run(...) call passes debug=True. In Flask and similar frameworks the debugger lets "
        "anyone who can reach it run code on the server.",
        "Turn debug mode off outside your own machine, for example from an environment "
        "setting that is off by default.",
        "TERVON found an app started in debug mode.",
    ),
    "py.tempfile_mktemp": _code(
        Severity.LOW,
        "CWE-377",
        "tempfile.mktemp returns a file name without creating the file, so another program "
        "can create that file first.",
        "Use tempfile.mkstemp or tempfile.NamedTemporaryFile, which create the file at once.",
        "TERVON found an old way of making temporary file names that others can race.",
    ),
    "py.bind_all_interfaces": _code(
        Severity.INFO,
        "CWE-1327",
        'A server is told to listen on every network interface: host="0.0.0.0" or "::" in a '
        'call, or bind(("0.0.0.0", port)). Anyone who can reach the machine can then reach '
        "the service, not only programs on the same machine. It is normal inside containers, "
        "so this is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "py.cors_any_origin_credentials": _code(
        Severity.HIGH,
        "CWE-942",
        'A call named CORS, cross_origin, add_middleware or Middleware allows every origin ("*" '
        "in origins or allow_origins) and also turns on credentials (supports_credentials or "
        "allow_credentials set to True) in the same call. Then any web site a signed-in user "
        "visits can send requests with the user's cookies and read the answers (some libraries "
        "do this by echoing the caller's origin).",
        "List the exact origins that may call the service, and turn credentials on only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "py.cors_any_origin": _code(
        Severity.LOW,
        "CWE-942",
        'Cross-origin access is open to every origin: "*" in the origins or allow_origins of a '
        "call named CORS, cross_origin, add_middleware or Middleware, an "
        'Access-Control-Allow-Origin header set to "*", or CORS_ALLOW_ALL_ORIGINS or '
        "CORS_ORIGIN_ALLOW_ALL set to True. Any web site can read the answers; that is fine "
        "for public data, not for anything private.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "py.tls_old_version": _code(
        Severity.MEDIUM,
        "CWE-326",
        "An old TLS or SSL version is named: ssl.PROTOCOL_SSLv2, PROTOCOL_SSLv3, PROTOCOL_TLSv1 "
        "or PROTOCOL_TLSv1_1, pyOpenSSL's SSLv2/SSLv3/TLSv1/TLSv1_1 _METHOD, or "
        "TLSVersion.SSLv3, TLSv1 or TLSv1_1 (for example as minimum_version). These versions "
        "have known attacks and are turned off by modern clients and servers.",
        "Use ssl.create_default_context() or PROTOCOL_TLS_CLIENT / PROTOCOL_TLS_SERVER, and "
        "set minimum_version to TLSVersion.TLSv1_2 or later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "py.weak_cipher": _code(
        Severity.MEDIUM,
        "CWE-327",
        "A weak cipher or mode is used: pycryptodome's DES, DES3, ARC2, ARC4, Blowfish or CAST "
        "new(...), MODE_ECB, or the cryptography package's TripleDES, ARC4, Blowfish, CAST5, "
        "IDEA, SEED or modes.ECB. These ciphers are broken or too weak, and ECB shows patterns "
        "in the data.",
        "Use AES-GCM or ChaCha20-Poly1305 (for example cryptography's AESGCM) with a new random "
        "nonce for every message.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "py.cookie_insecure": _code(
        Severity.MEDIUM,
        "CWE-614",
        "A cookie's Secure or HttpOnly flag is turned off: set_cookie(..., secure=False) or "
        "httponly=False, or SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, CSRF_COOKIE_SECURE, "
        "REMEMBER_COOKIE_SECURE or REMEMBER_COOKIE_HTTPONLY set to False. Without Secure the "
        "cookie is also sent over plain HTTP; without HttpOnly page scripts can read it, so a "
        "cross-site scripting bug can steal the session (CWE-1004).",
        "Set Secure and HttpOnly on session and login cookies (secure=True, httponly=True), "
        "and serve the site over HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "py.jwt_no_verify": _code(
        Severity.HIGH,
        "CWE-347",
        'jwt.decode (PyJWT, or python-jose\'s jwt) is called with options={"verify_signature": '
        'False} or algorithms=["none"]. The token\'s signature is then not checked, so anyone '
        "can write a token that is accepted.",
        "Verify every token: pass the key and a fixed list of the algorithms you use, and never "
        "turn verify_signature off or allow 'none'.",
        "TERVON found a JSON Web Token read without checking its signature.",
    ),
    "py.insecure_random": _code(
        Severity.MEDIUM,
        "CWE-338",
        "A random module function (random, randint, randrange, choice, choices, getrandbits, "
        "sample, uniform or randbytes) is called inside a function whose name contains token, "
        "secret, passw, nonce, salt or api_key / apikey. The random module is predictable and "
        "must not make secrets.",
        "Use the secrets module (secrets.token_urlsafe, secrets.choice) or os.urandom.",
        "TERVON found a predictable random number used where the name suggests a token, "
        "secret or password.",
    ),
}

RULES |= {
    "js.eval": _js(
        Severity.HIGH,
        "CWE-95",
        "eval is called on text, or Function or new Function on a function body (the last "
        "argument), that is not written out in full in the call, or setTimeout or setInterval "
        "is given joined or template text instead of a function (TERVON does not check what a "
        "name holds). If any part of that text comes from outside, an attacker can run their "
        "own JavaScript.",
        "Do not run text as code. Parse the data you need (for example with JSON.parse), pass "
        "a function to setTimeout and setInterval, or map allowed names to functions.",
        "TERVON found code that runs text as JavaScript, where the text is not written out in "
        "full in the call.",
    ),
    "js.child_process_exec": _js(
        Severity.HIGH,
        "CWE-78",
        "child_process exec or execSync runs a command line through the shell, and the command "
        "is not written out in full in the call (TERVON does not check what a name holds). If "
        "any part of it comes from outside, an attacker can add their own commands.",
        "Use execFile or spawn with a list of arguments and no shell, and check every argument "
        "against what you expect.",
        "TERVON found code that runs a shell command that is not written out in full in the call.",
    ),
    "js.inner_html": _js(
        Severity.HIGH,
        "CWE-79",
        "innerHTML or outerHTML is set, or document.write or document.writeln is called, with a "
        "value that is not written out in full in the code (TERVON does not check whether it "
        "was cleaned first). If any part of it comes from outside, an attacker can add their "
        "own script to the page.",
        "Set textContent for text, build elements with the DOM, or clean the HTML with a "
        "maintained sanitiser before inserting it.",
        "TERVON found code that puts HTML into a page from a value that is not written out in "
        "full, which can allow cross-site scripting.",
    ),
    "js.dangerously_set_inner_html": _js(
        Severity.HIGH,
        "CWE-79",
        "React's dangerouslySetInnerHTML is given a value that is not written out in full in "
        "the code (TERVON does not check whether it was cleaned first). If any part of it comes "
        "from outside, an attacker can add their own script to the page.",
        "Render the text as normal React children, or clean the HTML with a maintained "
        "sanitiser before passing it.",
        "TERVON found a React component that inserts raw HTML from a value that is not written "
        "out in full, which can allow cross-site scripting.",
    ),
    "js.sql_concat": _js(
        Severity.HIGH,
        "CWE-89",
        "The first argument of a function or method named query (on any object, usually a "
        "database client) is built by joining text with + or a template literal with ${...}. "
        "If any part comes from outside, an attacker can change the query.",
        "Use placeholders and pass the values separately, for example "
        "db.query('SELECT ... WHERE id = $1', [value]).",
        "TERVON found what looks like a database query built by joining text, which can allow "
        "SQL injection.",
    ),
    "js.tls_reject_unauthorized_off": _js(
        Severity.HIGH,
        "CWE-295",
        "rejectUnauthorized is set to false, or NODE_TLS_REJECT_UNAUTHORIZED is set to 0, which "
        "turns off checking of the server's TLS certificate. Anyone on the network path can "
        "then read or change the traffic.",
        "Remove the setting. For a private certificate authority, pass its certificate with "
        "the ca option.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
    "js.math_random_secret": _js(
        Severity.MEDIUM,
        "CWE-338",
        "Math.random is called inside a function whose name (or the name it is given to) "
        "contains token, secret or password. Math.random is predictable and must not make "
        "secrets.",
        "Use crypto.randomBytes, crypto.randomUUID or crypto.getRandomValues.",
        "TERVON found a predictable random number used where the name suggests a token, "
        "secret or password.",
    ),
    "js.weak_hash": _js(
        Severity.MEDIUM,
        "CWE-327",
        "createHash is called with 'md5' or 'sha1'. Both are broken for security uses such as "
        "passwords, signatures or integrity checks.",
        "Use sha256 or stronger; for passwords use a password hash such as crypto.scrypt, "
        "bcrypt or argon2.",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "js.jwt_none_or_no_verify": _js(
        Severity.MEDIUM,
        "CWE-347",
        "jwt.decode (jsonwebtoken's decode) is called in a file whose text has no verify( "
        "anywhere (a verify in another file is not seen; one in a comment counts), or an "
        "algorithms or algorithm option is set to 'none' (in any object, not only token code). "
        "decode reads a token without checking its signature, and 'none' means no signature at "
        "all, so anyone can write a token that is accepted.",
        "Check tokens with jwt.verify and a fixed list of the algorithms you use; never allow "
        "'none'.",
        "TERVON found jwt.decode, which reads a JSON Web Token without checking its signature, "
        "in a file with no verify call, or an algorithm option set to 'none'.",
    ),
    "js.bind_all_interfaces": _js(
        Severity.INFO,
        "CWE-1327",
        "listen(...) is given the host '0.0.0.0' or '::' (as an argument, or as host in an "
        "options object), so the server listens on every network interface. Anyone who can "
        "reach the machine can then reach the service. It is normal inside containers, so this "
        "is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "js.cors_any_origin_credentials": _js(
        Severity.HIGH,
        "CWE-942",
        "cors(...) (or a cors option object) allows every origin (origin: '*', or origin: true, "
        "which echoes the caller's origin) and also sets credentials: true in the same object. "
        "Then any web site a signed-in user visits can send requests with the user's cookies "
        "and read the answers.",
        "List the exact origins that may call the service, and turn credentials on only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "js.cors_any_origin": _js(
        Severity.LOW,
        "CWE-942",
        "Cross-origin access is open to every origin: cors(...) or a cors option object with "
        "origin: '*' or origin: true, an Access-Control-Allow-Origin header set to '*' with "
        "setHeader, header, set or append, or a headers object with that value. Any web site "
        "can read the answers; that is fine for public data, not for anything private. "
        "cors() with no options (which also allows every origin) is not reported.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "js.tls_old_version": _js(
        Severity.MEDIUM,
        "CWE-326",
        "An old TLS or SSL version is set: minVersion 'TLSv1', 'TLSv1.1' or 'SSLv3', "
        "secureProtocol 'TLSv1_method', 'TLSv1_1_method', 'SSLv3_method' or 'SSLv2_method', or "
        "tls.DEFAULT_MIN_VERSION set to one of those versions. These versions have known "
        "attacks and are turned off by modern clients and servers.",
        "Remove the setting (Node's default minimum is TLS 1.2) or set minVersion: 'TLSv1.2' or "
        "later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "js.weak_cipher": _js(
        Severity.MEDIUM,
        "CWE-327",
        "createCipheriv, createDecipheriv, createCipher or createDecipher is called with a weak "
        "cipher named in the call (DES, triple DES, RC2, RC4, Blowfish, CAST, IDEA or SEED) or "
        "an ECB mode (any name ending in -ecb, any case). These ciphers are broken or too weak, "
        "and ECB shows patterns in the data.",
        "Use 'aes-256-gcm' or 'chacha20-poly1305' with a new random nonce for every message.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "js.cookie_insecure": _js(
        Severity.MEDIUM,
        "CWE-614",
        "A cookie's secure or httpOnly option is set to false, in a cookie: { ... } object (for "
        "example express-session) or in the options of res.cookie(...). Without secure the "
        "cookie is also sent over plain HTTP; without httpOnly page scripts can read it, so a "
        "cross-site scripting bug can steal the session (CWE-1004).",
        "Set secure: true and httpOnly: true on session and login cookies, and serve the site "
        "over HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
}


_JAVA_LIMITS = (
    " TERVON matches each call or declaration as written in the Java syntax tree, by class "
    "name (it does not read import lines, so a class of your own with the same name counts); "
    "it does not follow values across statements or files, static imports or indirect calls, "
    "and it did not run the code."
)


def _java(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _JAVA_LIMITS)


RULES |= {
    "java.runtime_exec": _java(
        Severity.HIGH,
        "CWE-78",
        "Runtime.getRuntime().exec, or exec on a variable the file declares as Runtime, runs a "
        "command that is not written out in full in the call (TERVON does not check what a "
        "name holds). If any part of it comes from outside, an attacker can change the command, "
        "or add their own when it is run through a shell.",
        "Run the program with ProcessBuilder and a fixed list of arguments, without sh -c, and "
        "check every argument against what you expect.",
        "TERVON found code that runs a system command that is not written out in full in the call.",
    ),
    "java.sql_concat": _java(
        Severity.HIGH,
        "CWE-89",
        "The first argument of a method named execute, executeQuery, executeUpdate, "
        "executeLargeUpdate, addBatch, prepareStatement or prepareCall (on any object, usually a "
        "JDBC Statement or Connection) is built by joining text with +, or is String.format or "
        ".formatted with an argument that is not written out in full (any name counts, also "
        "Locale.US; the text .formatted is called on is not checked). If any part comes from "
        "outside, an attacker can change the query.",
        "Use a PreparedStatement with ? placeholders and set the values with setString, setInt "
        "and similar methods.",
        "TERVON found what looks like a database query built by joining text, which can allow "
        "SQL injection.",
    ),
    "java.object_input_stream": _java(
        Severity.HIGH,
        "CWE-502",
        "An ObjectInputStream is created (TERVON does not check where its data comes from or "
        "whether a deserialisation filter is set). Reading Java objects from untrusted data can "
        "run an attacker's code through classes on the class path.",
        "Use a data-only format such as JSON for anything that can come from outside; if you "
        "must read Java objects, set an ObjectInputFilter that allows only the classes you "
        "expect.",
        "TERVON found code that reads Java objects from a stream, which can run code if the "
        "data comes from an attacker.",
    ),
    "java.xxe_default_factory": _java(
        Severity.MEDIUM,
        "CWE-611",
        "A DocumentBuilderFactory, SAXParserFactory or XMLInputFactory is created, and the same "
        "method (or, for a field or initialiser block, the class body) does not turn DTDs or "
        "external entities off: disallow-doctype-decl set to true, external-general-entities, "
        "external-parameter-entities, load-external-dtd, SUPPORT_DTD or "
        'isSupportingExternalEntities set to false, or ACCESS_EXTERNAL_DTD set to "" '
        "(FEATURE_SECURE_PROCESSING or setExpandEntityReferences(false) alone do not count; a "
        "setting written in a comment counts). With the defaults, an XML document can make the "
        "parser read local files or contact other servers.",
        "Turn DTDs off on the factory before use, for example "
        'setFeature("http://apache.org/xml/features/disallow-doctype-decl", true), or set '
        "XMLInputFactory.SUPPORT_DTD to false.",
        "TERVON found an XML parser created with its default settings, which can let an XML "
        "document read files or reach other servers.",
    ),
    "java.weak_hash": _java(
        Severity.MEDIUM,
        "CWE-327",
        'MessageDigest.getInstance is called with "MD5", "MD2", "MD4", "SHA" or "SHA-1" '
        "(any case). These are broken for security uses such as passwords, signatures or "
        "integrity checks.",
        'Use MessageDigest.getInstance("SHA-256") or stronger; for passwords use a password '
        "hash such as PBKDF2, bcrypt, scrypt or argon2.",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "java.weak_cipher": _java(
        Severity.HIGH,
        "CWE-327",
        "Cipher.getInstance is called with DES, DESede (triple DES), RC2, RC4, ARCFOUR or "
        'Blowfish, with ECB mode for an algorithm other than RSA, or with "AES" alone (which '
        "means ECB). These ciphers are broken or too weak, and ECB shows patterns in the data.",
        'Use Cipher.getInstance("AES/GCM/NoPadding") with a new random nonce for every message.',
        "TERVON found a weak or badly configured cipher.",
    ),
    "java.trust_all_certs": _java(
        Severity.HIGH,
        "CWE-295",
        "A checkServerTrusted method is empty (or only returns), a verify(String, SSLSession) "
        "method only returns true, or a lambda that only returns true is given to "
        "setHostnameVerifier or setDefaultHostnameVerifier or stored as a HostnameVerifier. "
        "That accepts any certificate or host name, so anyone on the network path can read or "
        "change the traffic.",
        "Remove the custom trust manager or verifier and use the defaults. For a private "
        "certificate authority, load its certificate into a trust store.",
        "TERVON found code that accepts any server certificate or host name.",
    ),
    "java.insecure_random": _java(
        Severity.LOW,
        "CWE-338",
        "java.util.Random is created, or Math.random or ThreadLocalRandom.current is called "
        "(TERVON does not check what the numbers are used for). These are predictable and must "
        "not make tokens, passwords, keys or session ids; for other uses this can be fine. In a "
        "file with any folder in its path named test, tests, spec, specs, fixtures, examples or "
        "docs (also inside src/main), it is listed as INFO.",
        "Use java.security.SecureRandom wherever the number must be hard to guess.",
        "TERVON found a predictable random number generator; it matters if it makes tokens, "
        "passwords or keys.",
    ),
}

RULES |= {
    "java.bind_all_interfaces": _java(
        Severity.INFO,
        "CWE-1327",
        'new InetSocketAddress("0.0.0.0", port) or ("::", port) makes a server listen on every '
        "network interface. Anyone who can reach the machine can then reach the service. It is "
        "normal inside containers, so this is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "java.cors_any_origin_credentials": _java(
        Severity.HIGH,
        "CWE-942",
        'Every origin is allowed ("*" in @CrossOrigin origins, value or originPatterns, or in '
        "allowedOrigins, allowedOriginPatterns, addAllowedOrigin or addAllowedOriginPattern) "
        'and credentials are turned on in the same annotation (allowCredentials = "true") or '
        "later in the same call chain (.allowCredentials(true)). Then any web site a signed-in "
        "user visits can send requests with the user's cookies and read the answers (Spring "
        'refuses allowedOrigins("*") with credentials at run time; allowedOriginPatterns '
        "accepts it).",
        "List the exact origins that may call the service, and turn credentials on only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "java.cors_any_origin": _java(
        Severity.LOW,
        "CWE-942",
        'Cross-origin access is open to every origin: "*" in @CrossOrigin origins, value or '
        "originPatterns, in allowedOrigins, allowedOriginPatterns, addAllowedOrigin or "
        'addAllowedOriginPattern, or an Access-Control-Allow-Origin header set to "*" with '
        "setHeader or addHeader. Any web site can read the answers; that is fine for public "
        "data, not for anything private. @CrossOrigin with no origins (which also allows every "
        "origin) is not reported.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "java.tls_old_version": _java(
        Severity.MEDIUM,
        "CWE-326",
        'SSLContext.getInstance is called with "TLSv1", "TLSv1.1", "SSLv3", "SSLv2" or '
        '"SSLv2Hello", or one of those is listed in setEnabledProtocols(new String[] {...}). '
        "These versions have known attacks and are turned off by modern clients and servers.",
        'Use SSLContext.getInstance("TLSv1.3") or "TLS" and enable only TLSv1.2 and TLSv1.3.',
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "java.cookie_insecure": _java(
        Severity.MEDIUM,
        "CWE-614",
        "setSecure(false) or setHttpOnly(false) (for example on a servlet Cookie), or "
        "secure(false) or httpOnly(false) (for example on Spring's ResponseCookie builder), is "
        "called. Without Secure the cookie is also sent over plain HTTP; without HttpOnly page "
        "scripts can read it, so a cross-site scripting bug can steal the session (CWE-1004).",
        "Set Secure and HttpOnly to true on session and login cookies, and serve the site over "
        "HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "java.jwt_no_verify": _java(
        Severity.HIGH,
        "CWE-347",
        "A JSON Web Token library is told to accept tokens without a signature: jjwt's "
        "unsecured(), parseUnsecuredClaims, parseUnsecuredContent, parseClaimsJwt or "
        "parsePlaintextJwt, or auth0's Algorithm.none(). Anyone can then write a token that is "
        "accepted.",
        "Accept only signed tokens: verify with a key (jjwt verifyWith(key) and "
        "parseSignedClaims) and a fixed algorithm, never none.",
        "TERVON found JSON Web Tokens accepted without a signature.",
    ),
}

# Under a test, fixture, example or docs folder (patterns hits go through the engine's
# _TEST_TWINS), one severity lower: there predictable numbers are usually test data.
RULES["java.insecure_random.test_path"] = RULES["java.insecure_random"]._replace(
    severity=Severity.INFO,
    plain=RULES["java.insecure_random"].plain
    + " It is in a test, spec, fixture, example or docs folder or a Ruby test file, where "
    "predictable numbers are usually test data.",
)


_C_LIMITS = (
    " TERVON matches each call as written in the C or C++ syntax tree, by function name (also "
    "std:: and :: in C++; a function of your own with the same name counts); it does not "
    "expand macros, follow values across statements or files, or follow calls through "
    "pointers, and it did not run the code."
)
_WRITTEN = (
    "written out in the call (a string literal, literals joined side by side, also with a "
    "macro between them, or NULL)"
)


def _c(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _C_LIMITS)


RULES |= {
    "c.gets": _c(
        Severity.CRITICAL,
        "CWE-242",
        "gets is called. It reads a line of any length into a fixed buffer and cannot be told "
        "the buffer's size, so a long line overwrites the memory after it. It was removed from "
        "the C language in C11.",
        "Use fgets(buf, sizeof buf, stdin) or getline, and handle a line that is too long.",
        "TERVON found gets, which can always be made to overflow its buffer.",
    ),
    "c.strcpy_strcat": _c(
        Severity.HIGH,
        "CWE-120",
        "strcpy, strcat, stpcpy or wcscpy is called (every call is reported: TERVON does not "
        "check the sizes). These copy until the end of the source text and do not know the "
        "size of the destination, so a longer source overflows it.",
        "Use a copy that is given the destination size, such as snprintf, strlcpy or strlcat "
        "where available, or check the length first; in C++ use std::string.",
        "TERVON found a string copy that does not know the size of its destination.",
    ),
    "c.sprintf": _c(
        Severity.HIGH,
        "CWE-120",
        "sprintf or vsprintf is called (every call is reported: TERVON does not check the "
        "sizes). These write the whole formatted text whatever the size of the buffer, so a "
        "long value overflows it.",
        "Use snprintf or vsnprintf with the buffer size, and check the returned length; in C++ "
        "use std::string or std::format.",
        "TERVON found formatted text written into a buffer without its size.",
    ),
    "c.scanf_unbounded": _c(
        Severity.HIGH,
        "CWE-120",
        "scanf, fscanf or sscanf is called with a format "
        + _WRITTEN
        + " that holds %s or %[...] with no width (and no * or m). That reads a word of any "
        "length into a fixed buffer, so a long input overflows it. A format held in a "
        "variable, written with escapes such as \\x73 or, in C++, joined with a macro is not "
        "checked.",
        'Give every %s and %[ a width one less than the buffer size, for example "%31s" for '
        "char buf[32], or read the line with fgets and parse it.",
        "TERVON found input read into a buffer with no length limit.",
    ),
    "c.system_popen": _c(
        Severity.HIGH,
        "CWE-78",
        "system or popen runs a command that is not "
        + _WRITTEN
        + " (TERVON does not check what a name holds). The command is run by a shell, so if "
        "any part comes from outside, an attacker can change it or add their own.",
        "Run the program directly with posix_spawn or fork and execv and a fixed list of "
        "arguments, without a shell, and check every argument against what you expect.",
        "TERVON found code that runs a shell command that is not written out in full in the call.",
    ),
    "c.printf_format_string": _c(
        Severity.HIGH,
        "CWE-134",
        "The format of printf (first argument), fprintf or syslog (second argument) is not "
        + _WRITTEN
        + "; a translated format such as gettext(...) counts as not written out. If the text "
        "can come from outside, %n and other conversions in it can read or write memory.",
        'Pass the text as an argument to a fixed format, for example printf("%s", text).',
        "TERVON found a print call whose format may come from outside, which can let an "
        "attacker read or change memory.",
    ),
    "c.tmpnam_mktemp": _c(
        Severity.LOW,
        "CWE-377",
        "tmpnam, tempnam or mktemp is called. They return a file name that is not yet "
        "created, so another program can create that file first (for example a link to "
        "another file) before this one opens it.",
        "Use mkstemp, mkdtemp or tmpfile, which create the file or folder and open it in one step.",
        "TERVON found a temporary file name made in a way another program can race.",
    ),
    "c.bind_all_interfaces": _c(
        Severity.INFO,
        "CWE-1327",
        "INADDR_ANY or in6addr_any is used (each line is reported; usually as a socket's "
        "address before bind), so a server listens on every network interface. Anyone who can "
        "reach the machine can then reach the service. It is normal for servers and inside "
        "containers, so this is listed only.",
        "Bind to INADDR_LOOPBACK (127.0.0.1) unless the service must be reached from other "
        "machines, and put it behind a firewall when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "c.tls_old_version": _c(
        Severity.MEDIUM,
        "CWE-326",
        "OpenSSL is set up with an old TLS or SSL version: SSLv2_method, SSLv3_method, "
        "TLSv1_method or TLSv1_1_method (or their client_ and server_ forms), or "
        "SSL_CTX_set_min_proto_version / SSL_set_min_proto_version with SSL3_VERSION, "
        "TLS1_VERSION or TLS1_1_VERSION. These versions have known attacks and are turned off "
        "by modern clients and servers.",
        "Use TLS_method, TLS_client_method or TLS_server_method and set the minimum to "
        "TLS1_2_VERSION or later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "c.weak_cipher": _c(
        Severity.MEDIUM,
        "CWE-327",
        "An OpenSSL weak cipher or mode is called by name: EVP_des_*, EVP_rc4*, EVP_rc2*, "
        "EVP_bf_*, EVP_cast5_*, EVP_idea_*, EVP_seed_*, any EVP_*_ecb, or the DES_*, RC4, "
        "RC4_set_key and BF_* functions. These ciphers are broken or too weak, and ECB shows "
        "patterns in the data.",
        "Use EVP_aes_256_gcm() or EVP_chacha20_poly1305() with a new random nonce for every "
        "message.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "c.weak_hash": _c(
        Severity.MEDIUM,
        "CWE-327",
        "MD4, MD4_Init, MD5, MD5_Init, SHA1, SHA1_Init, EVP_md4, EVP_md5 or EVP_sha1 (OpenSSL) "
        "is called. MD4, MD5 and SHA-1 are broken for security uses such as passwords, "
        "signatures or integrity checks.",
        "Use SHA-256 or stronger (EVP_sha256()); for passwords use a password hash such as "
        "PKCS5_PBKDF2_HMAC, scrypt or argon2.",
        "TERVON found a weak hash function (MD4, MD5 or SHA-1).",
    ),
    "c.tls_verify_off": _c(
        Severity.HIGH,
        "CWE-295",
        "Certificate checks are turned off: SSL_CTX_set_verify or SSL_set_verify with "
        "SSL_VERIFY_NONE in a file that also connects as a client (SSL_connect, a "
        "*_client_method or SSL_set_connect_state; SSL_VERIFY_NONE is the usual setting on a "
        "server, and a client connection made in another file is not looked for), or "
        "curl_easy_setopt with CURLOPT_SSL_VERIFYPEER, "
        "CURLOPT_SSL_VERIFYHOST or their CURLOPT_PROXY_ forms set to 0. Anyone on the network "
        "path can then read or change the traffic.",
        "Use SSL_VERIFY_PEER (with a trust store) and leave curl's VERIFYPEER at 1 and "
        "VERIFYHOST at 2. For a private certificate authority, load its certificate instead.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
}


_GO_LIMITS = (
    " TERVON matches each call or setting as written in the Go syntax tree, with the file's "
    "import lines resolved (also renamed imports, not dot imports); it does not follow values "
    "across statements or files or follow indirect calls, and it did not run the code."
)


def _go(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _GO_LIMITS)


RULES |= {
    "go.exec_command_shell": _go(
        Severity.HIGH,
        "CWE-78",
        "exec.Command (or exec.CommandContext) runs sh, bash, /bin/sh or /bin/bash with -c and "
        "a command that is not written out in full in the call (a string literal, or literals "
        "joined with +; TERVON does not check what a name holds). The shell reads the whole "
        "text, so if any part comes from outside, an attacker can change the command or add "
        "their own.",
        'Run the program directly, exec.Command("prog", arg1, arg2), without a shell, and '
        "check every argument against what you expect.",
        "TERVON found code that runs a shell command that is not written out in full in the call.",
    ),
    "go.sql_concat": _go(
        Severity.HIGH,
        "CWE-89",
        "The query argument of a method named Query, QueryRow, Exec (first argument), "
        "QueryContext, QueryRowContext or ExecContext (second argument) is built by joining "
        "text with + or with fmt.Sprintf, from a part that is not written out in full. Any "
        "receiver counts, usually a database/sql DB, Tx or Conn. If any part comes from "
        "outside, an attacker can change the query.",
        'Pass the values as arguments with placeholders, for example db.Query("SELECT * FROM '
        't WHERE id = ?", id) (or $1 for PostgreSQL drivers).',
        "TERVON found what looks like a database query built by joining text, which can allow "
        "SQL injection.",
    ),
    "go.tls_insecure_skip_verify": _go(
        Severity.HIGH,
        "CWE-295",
        "InsecureSkipVerify is set to true, as a field in a composite literal (in any type, "
        "usually tls.Config) or in an assignment of one value. That turns off the server "
        "certificate and host name checks, so anyone on the network path can read or change "
        "the traffic.",
        "Remove InsecureSkipVerify. For a private certificate authority, add its certificate "
        "to the RootCAs pool of the tls.Config.",
        "TERVON found TLS set up to accept any server certificate.",
    ),
    "go.weak_hash": _go(
        Severity.MEDIUM,
        "CWE-327",
        "md5.New, md5.Sum, sha1.New or sha1.Sum (crypto/md5, crypto/sha1) is called. MD5 and "
        "SHA-1 are broken for security uses such as passwords, signatures or integrity checks.",
        "Use crypto/sha256 or stronger; for passwords use a password hash such as bcrypt, "
        "scrypt or argon2 (golang.org/x/crypto).",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "go.math_rand_secret": _go(
        Severity.MEDIUM,
        "CWE-338",
        "The file imports math/rand (or math/rand/v2) and also a crypto/ package, so it may "
        "use predictable numbers for keys, tokens or nonces (TERVON does not check what the "
        "numbers are used for; it reports the first math/rand import of the file once). "
        "math/rand numbers can be guessed.",
        "Use crypto/rand wherever the number must be hard to guess.",
        "TERVON found a predictable random number generator in a file that also does "
        "cryptography; it matters if it makes keys, tokens or passwords.",
    ),
    "go.unsafe_pointer": _go(
        Severity.LOW,
        "CWE-119",
        "unsafe.Pointer is used (each line is reported; TERVON does not check how). It skips "
        "Go's type and memory checks, so a wrong conversion or pointer arithmetic can read or "
        "write the wrong memory.",
        "Avoid unsafe where a typed alternative exists; where it is needed, follow the rules in "
        "the unsafe package documentation and keep the code small and reviewed.",
        "TERVON found unsafe.Pointer, which turns off Go's memory checks for that code.",
    ),
    "go.bind_all_interfaces": _go(
        Severity.INFO,
        "CWE-1327",
        "Listen, ListenAndServe, ListenAndServeTLS, ListenPacket or ListenTLS is given an "
        'address written as "0.0.0.0:port" or "[::]:port", or a struct field Addr is set to '
        "one, so the server listens on every network interface. Anyone who can reach the "
        'machine can then reach the service. ":port" means the same but is not reported; it is '
        "normal inside containers, so this is listed only.",
        'Listen on "127.0.0.1:port" unless the service must be reached from other machines, '
        "and put it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "go.cors_any_origin_credentials": _go(
        Severity.HIGH,
        "CWE-942",
        "A cors.Options or cors.Config literal allows every origin (AllowedOrigins or "
        'AllowOrigins holding "*", or AllowAllOrigins: true) and also sets AllowCredentials: '
        "true. Then any web site a signed-in user visits can send requests with the user's "
        "cookies and read the answers (some libraries do this by echoing the caller's origin).",
        "List the exact origins that may call the service, and turn credentials on only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "go.cors_any_origin": _go(
        Severity.LOW,
        "CWE-942",
        "Cross-origin access is open to every origin: a cors.Options or cors.Config literal "
        'with AllowedOrigins or AllowOrigins holding "*" or AllowAllOrigins: true, or an '
        'Access-Control-Allow-Origin header set to "*" with Set, Add or Header. Any web site '
        "can read the answers; that is fine for public data, not for anything private.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "go.tls_old_version": _go(
        Severity.MEDIUM,
        "CWE-326",
        "MinVersion is set to tls.VersionTLS10, VersionTLS11 or VersionSSL30, in a composite "
        "literal (usually tls.Config) or in an assignment of one value. These versions have "
        "known attacks and are turned off by modern clients and servers.",
        "Remove MinVersion (Go's default minimum is TLS 1.2) or set it to tls.VersionTLS12 or "
        "later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "go.weak_cipher": _go(
        Severity.MEDIUM,
        "CWE-327",
        "des.NewCipher, des.NewTripleDESCipher (crypto/des) or rc4.NewCipher (crypto/rc4) is "
        "called. DES, triple DES and RC4 are broken or too weak.",
        "Use crypto/aes with cipher.NewGCM, or golang.org/x/crypto/chacha20poly1305, with a new "
        "random nonce for every message.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "go.cookie_insecure": _go(
        Severity.MEDIUM,
        "CWE-614",
        "An http.Cookie literal sets Secure: false or HttpOnly: false. Without Secure the "
        "cookie is also sent over plain HTTP; without HttpOnly page scripts can read it, so a "
        "cross-site scripting bug can steal the session (CWE-1004). A cookie that leaves the "
        "fields out has them off too, but is not reported.",
        "Set Secure: true and HttpOnly: true on session and login cookies, and serve the site "
        "over HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "go.jwt_no_verify": _go(
        Severity.HIGH,
        "CWE-347",
        "jwt.SigningMethodNone or jwt.UnsafeAllowNoneSignatureType (golang-jwt and its "
        "forks; any package with those names counts) is used, which makes or accepts tokens "
        "with no signature. Anyone can then write a token that is accepted.",
        "Sign and verify tokens with a key and a fixed algorithm (for example HS256 or "
        "RS256), and check the algorithm in the key function.",
        "TERVON found JSON Web Tokens made or accepted without a signature.",
    ),
}


_PHP_LIMITS = (
    " TERVON matches each call as written in the PHP syntax tree (PHP mixed with HTML), by "
    "function name in lower case, unqualified or with a leading backslash; it does not follow "
    "values across statements or files, calls through variables or functions renamed with use "
    "function, and it did not run the code."
)
_PHP_VALUE = (
    "not written out (it holds a variable, also inside a double-quoted string or heredoc, or a "
    "function or method call; TERVON does not check what the value holds)"
)


def _php(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _PHP_LIMITS)


RULES |= {
    "php.eval": _php(
        Severity.HIGH,
        "CWE-95",
        "eval is given PHP code that is "
        + _PHP_VALUE
        + ". If any part comes from outside, an attacker can run their own code on the server.",
        "Do not build code to run: use a lookup table, a switch or a parser for the data instead "
        "of eval.",
        "TERVON found PHP code run with eval from text that can change.",
    ),
    "php.shell_exec": _php(
        Severity.HIGH,
        "CWE-78",
        "exec, system, passthru, shell_exec, popen or proc_open is given a command that is "
        + _PHP_VALUE
        + ", or backticks hold a variable or call (a proc_open command array, which runs no "
        "shell, is not reported). The shell reads the whole text, so if any part comes from "
        "outside, an attacker can change the command or add their own.",
        "Run the program without a shell, for example proc_open with an array of arguments, "
        "and check every argument against what you expect; escapeshellarg on each value is the "
        "least to do.",
        "TERVON found code that runs a shell command that is not written out in full.",
    ),
    "php.unserialize": _php(
        Severity.HIGH,
        "CWE-502",
        "unserialize is given data that is "
        + _PHP_VALUE
        + " without the option 'allowed_classes' => false. Serialized PHP can create objects "
        "of any loaded class, and their magic methods (__wakeup, __destruct) can then run "
        "code an attacker chose.",
        "Use json_decode for data from outside. Where unserialize is needed, pass "
        "['allowed_classes' => false] and check the data's signature first.",
        "TERVON found PHP objects read from data that can change, which can let an attacker run "
        "code.",
    ),
    "php.include_variable": _php(
        Severity.HIGH,
        "CWE-98",
        "include, include_once, require or require_once is given a path that holds a variable "
        "(paths built only from strings, constants such as __DIR__ and function calls are not "
        "reported). If any part comes from outside, an attacker can load another file, or with "
        "allow_url_include a remote one, and run it as PHP.",
        "Include only fixed paths. To choose a page or template, map the input to a fixed list "
        "of allowed files.",
        "TERVON found a PHP file loaded from a path that can change.",
    ),
    "php.sql_concat": _php(
        Severity.HIGH,
        "CWE-89",
        "The query given to mysqli_query, mysqli_multi_query, mysqli_real_query (second "
        "argument), mysql_query, pg_query, pg_send_query, or a method named query, exec, "
        "multi_query or real_query on any receiver (first argument) is joined with . or is a "
        "double-quoted string or heredoc, and holds a variable or call. If any part comes from "
        "outside, an attacker can change the query.",
        "Use prepared statements with placeholders, for example $pdo->prepare('SELECT * FROM t "
        "WHERE id = ?') and execute([$id]), or mysqli's prepare and bind_param.",
        "TERVON found what looks like a database query built by joining text, which can allow "
        "SQL injection.",
    ),
    "php.weak_hash": _php(
        Severity.MEDIUM,
        "CWE-916",
        "md5 or sha1, or hash with 'md5' or 'sha1', is given a value with a variable, property, "
        "key or name starting with pass (such as $password or $_POST['pass']); other uses of md5 "
        "and sha1 are not reported. MD5 and SHA-1 are fast and broken, so stored password "
        "hashes made with them can be guessed quickly.",
        "Use password_hash($password, PASSWORD_DEFAULT) to store a password and password_verify "
        "to check it.",
        "TERVON found a password hashed with a fast, weak hash (MD5 or SHA-1).",
    ),
    "php.tls_verify_off": _php(
        Severity.HIGH,
        "CWE-295",
        "Certificate checks are turned off: curl_setopt or an options array sets "
        "CURLOPT_SSL_VERIFYPEER, CURLOPT_SSL_VERIFYHOST or their CURLOPT_PROXY_ forms to false "
        "or 0, or an array sets 'verify_peer', 'verify_peer_name' (stream context) or 'verify' "
        "(the Guzzle option; any array with that key counts) to false or 0. Anyone on the "
        "network path can then read or change the traffic.",
        "Leave the checks on (VERIFYPEER true, VERIFYHOST 2, verify_peer true). For a private "
        "certificate authority, point CURLOPT_CAINFO, 'cafile' or Guzzle's 'verify' at its "
        "certificate.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
    "php.insecure_random": _php(
        Severity.LOW,
        "CWE-338",
        "rand, mt_rand or uniqid is called inside a function or method, or on the right side "
        "of an assignment, whose name has token, secret, password, nonce, salt or API key as a "
        "whole part (such as generateToken or $csrf_token). These numbers can be guessed, so "
        "a token made from them can be too.",
        "Use random_bytes or random_int, for example bin2hex(random_bytes(32)) for a token.",
        "TERVON found a predictable random number used where a secret is made.",
    ),
    "php.cors_any_origin_credentials": _php(
        Severity.HIGH,
        "CWE-942",
        "An Access-Control-Allow-Origin header is set to * (with header() or a set, header, "
        "withHeader, withAddedHeader or setHeader method) in a file that also sets "
        "Access-Control-Allow-Credentials to true (anywhere in the file, comments included). "
        "Code that allows credentials for every origin often echoes the caller's origin, so "
        "any web site a signed-in user visits can send requests with the user's cookies and "
        "read the answers.",
        "List the exact origins that may call the service, and allow credentials only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "php.cors_any_origin": _php(
        Severity.LOW,
        "CWE-942",
        "An Access-Control-Allow-Origin header is set to * with header() or a set, header, "
        "withHeader, withAddedHeader or setHeader method. Any web site can read the answers; "
        "that is fine for public data, not for anything private.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "php.tls_old_version": _php(
        Severity.MEDIUM,
        "CWE-326",
        "An old TLS or SSL version is chosen: CURL_SSLVERSION_TLSv1, _TLSv1_0, _TLSv1_1, "
        "_SSLv2 or _SSLv3, or a STREAM_CRYPTO_METHOD_ SSLv2, SSLv3, TLSv1_0 or TLSv1_1 constant, "
        "given as an argument or array value, or CURLOPT_SSLVERSION set to 1 to 5. These "
        "versions have known attacks and are turned off by modern clients and servers. "
        "CURL_SSLVERSION_TLSv1 (and 1) means TLS 1.0 or later, so curl may still negotiate up "
        "to a newer version; it is reported because it allows TLS 1.0 and 1.1 (common in older "
        "code).",
        "Leave CURLOPT_SSLVERSION unset or use CURL_SSLVERSION_TLSv1_2 or later, and "
        "STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT or later in stream contexts.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "php.cookie_insecure": _php(
        Severity.MEDIUM,
        "CWE-614",
        "A cookie's Secure or HttpOnly flag is written out as false: 'secure' or 'httponly' => "
        "false in the options array of setcookie, setrawcookie or session_set_cookie_params, "
        "false at the secure or httponly position of their arguments, or ini_set of "
        "session.cookie_secure or session.cookie_httponly to false, 0, '0', 'off' or ''. "
        "Without Secure the cookie is also sent over plain HTTP; without HttpOnly page scripts "
        "can read it, so a cross-site scripting bug can steal the session (CWE-1004). Flags "
        "left out are off too, but are not reported.",
        "Set 'secure' => true and 'httponly' => true (and 'samesite') on session and login "
        "cookies, and serve the site over HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "php.weak_cipher": _php(
        Severity.MEDIUM,
        "CWE-327",
        "openssl_encrypt or openssl_decrypt is given a DES, triple DES, DESX, RC2, RC4, "
        "Blowfish, CAST5, IDEA or SEED method or any -ecb method, written out, or an mcrypt "
        "constant for DES, triple DES, RC2, RC4 (ARCFOUR), Blowfish or ECB mode is passed. "
        "These ciphers are broken or too weak, and ECB shows patterns in the data.",
        "Use openssl_encrypt with 'aes-256-gcm' and a new random IV for every message, or "
        "sodium_crypto_secretbox.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "php.bind_all_interfaces": _php(
        Severity.INFO,
        "CWE-1327",
        "stream_socket_server is given an address written as scheme://0.0.0.0:port or "
        "scheme://[::]:port, or socket_bind the address '0.0.0.0' or '::', so the server "
        "listens on every network interface. Anyone who can reach the machine can then reach "
        "the service. It is normal for servers and inside containers, so this is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
}

# Under a test, fixture, example or docs folder (the engine's _TEST_TWINS), one severity
# lower, as java.insecure_random: there predictable numbers are usually test data.
RULES["php.insecure_random.test_path"] = RULES["php.insecure_random"]._replace(
    severity=Severity.INFO,
    plain=RULES["php.insecure_random"].plain
    + " It is in a test, spec, fixture, example or docs folder or a Ruby test file, where "
    "predictable numbers are usually test data.",
)


_RB_LIMITS = (
    " TERVON matches each call, hash pair or assignment as written in the Ruby syntax tree, "
    "by method name and with the receiver as written; it does not follow values across "
    "statements or files, calls through send or aliases, or ERB templates, and it did not run "
    "the code."
)
_RB_BUILT = (
    "built from parts: a double-quoted string, heredoc or backticks with an interpolation "
    "(#{...}) holding a variable or method call, or +, % or << joining one (TERVON does not "
    "check what the value holds)"
)


def _rb(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _RB_LIMITS)


RULES |= {
    "rb.eval": _rb(
        Severity.HIGH,
        "CWE-95",
        "eval (with no receiver, on Kernel or on a binding), instance_eval, class_eval or "
        "module_eval is given Ruby code that is not written out (it holds a variable or method "
        "call, or an interpolation of one; a block is not reported). If any part comes from "
        "outside, an attacker can run their own code on the server.",
        "Do not build code to run: use a lookup table, case or public_send with a fixed list of "
        "allowed method names, or define_method with a block.",
        "TERVON found Ruby code run with eval from text that can change.",
    ),
    "rb.shell_interpolation": _rb(
        Severity.HIGH,
        "CWE-78",
        "Backticks or %x hold an interpolated variable or call, or system, exec, spawn, "
        "IO.popen or an Open3 call (capture2, capture2e, capture3, popen2, popen2e, popen3) is "
        "given one command string "
        + _RB_BUILT
        + ". A single command string runs in a shell, so if any part comes from outside, an "
        "attacker can change the command or add their own.",
        "Pass the program and each argument separately, for example system('ls', '-l', dir) or "
        "Open3.capture2('git', 'log', ref), so no shell reads them, and check every argument "
        "against what you expect; Shellwords.escape on each value is the least to do.",
        "TERVON found code that runs a shell command built from text that can change.",
    ),
    "rb.marshal_load": _rb(
        Severity.HIGH,
        "CWE-502",
        "Marshal.load or Marshal.restore is given data that is not written out (a deep copy, "
        "Marshal.load(Marshal.dump(x)), is not reported). Marshal data can create objects of "
        "any loaded class, and loading crafted data can run code an attacker chose.",
        "Use JSON (JSON.parse) for data from outside. Load Marshal data only from a source you "
        "control, and check its signature first (for example with ActiveSupport::MessageVerifier).",
        "TERVON found Ruby objects read with Marshal from data that can change, which can let an "
        "attacker run code.",
    ),
    "rb.yaml_unsafe_load": _rb(
        Severity.HIGH,
        "CWE-502",
        "YAML.unsafe_load or unsafe_load_file (or the Psych ones) is given data that is not "
        "written out. unsafe_load can create objects of any class, and loading crafted YAML that "
        "way can run an attacker's code. (Plain YAML.load is not reported: since Psych 4, Ruby "
        "3.1, it reads only basic types unless told otherwise.)",
        "Use YAML.safe_load (with permitted_classes: for the few classes you need) for data from "
        "outside, and never unsafe_load it.",
        "TERVON found code that reads YAML in a way that can create any Ruby object.",
    ),
    "rb.sql_interpolation": _rb(
        Severity.HIGH,
        "CWE-89",
        "The first argument of an Active Record or database query method (where, where.not, "
        "rewhere, having, order, reorder, group, joins, from, select, pluck, find_by, "
        "find_by_sql, count_by_sql, exists?, update_all, delete_all, execute, exec_query, "
        "exec_update, exec_delete, exec_insert, select_all, select_one, select_value, "
        "select_values, select_rows, a query or exec method on any receiver, or Arel.sql) is "
        + _RB_BUILT
        + ". If any part comes from outside, an attacker can change the query.",
        "Use placeholders and let the database driver pass the values: where('name = ?', name) "
        "or where(name: name), and for raw SQL sanitize_sql_array or exec_query with binds. "
        "Check column names for order and group against a fixed list.",
        "TERVON found what looks like a database query built by putting text into it, which "
        "can allow SQL injection.",
    ),
    "rb.tls_verify_off": _rb(
        Severity.HIGH,
        "CWE-295",
        "Certificate checks are turned off: OpenSSL::SSL::VERIFY_NONE is given to verify_mode "
        "or verify_ssl (as a hash pair or a setting) or assigned over VERIFY_PEER, a verify_ssl, "
        "ssl_verify_peer, ssl_verifypeer or ssl_verifyhost option or setting is set to false or "
        "0, verify_mode is set to 0, or verify: false is given in an ssl: or ssl_options: hash "
        "(Faraday), to conn.ssl.verify, or among the options of a call that looks like an HTTP "
        "client's (HTTParty, Excon, rest-client, Typhoeus, HTTPX, http.rb, or a first argument "
        "that is an http(s) URL or named like a URL). Anyone on the network path can then read "
        "or change the traffic.",
        "Leave verification on (OpenSSL::SSL::VERIFY_PEER, the library's default). For a "
        "private certificate authority, give its certificate with ca_file or cert_store.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
    "rb.weak_hash": _rb(
        Severity.MEDIUM,
        "CWE-327",
        "Digest::MD5 or Digest::SHA1 (also under OpenSSL::Digest::) is used, or "
        "OpenSSL::Digest.new, digest or hexdigest is given 'md5' or 'sha1'. Both are broken "
        "for security uses such as passwords, signatures or integrity checks.",
        "Use Digest::SHA256 or OpenSSL::Digest.new('SHA256') or stronger; for passwords use a "
        "password hash such as bcrypt (has_secure_password) or argon2.",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "rb.cors_any_origin_credentials": _rb(
        Severity.HIGH,
        "CWE-942",
        "Cross-origin access is open to every origin (rack-cors origins '*' or /.*/, or an "
        "Access-Control-Allow-Origin header set to * with set_header, add_header, a hash pair "
        "or headers[...] =) in a file that also allows credentials (credentials: true or an "
        "Access-Control-Allow-Credentials: true header, anywhere in the file, comments "
        "included). Code that allows credentials for every origin often echoes the caller's "
        "origin, so any web site a signed-in user visits can send requests with the user's "
        "cookies and read the answers.",
        "List the exact origins that may call the service, and allow credentials only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "rb.cors_any_origin": _rb(
        Severity.LOW,
        "CWE-942",
        "Cross-origin access is open to every origin: rack-cors origins '*' or /.*/, or an "
        "Access-Control-Allow-Origin header set to * with set_header, add_header, a hash pair "
        "or headers[...] =. Any web site can read the answers; that is fine for public data, "
        "not for anything private.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "rb.cookie_insecure": _rb(
        Severity.MEDIUM,
        "CWE-614",
        "A cookie's Secure or HttpOnly flag is written out as false: a secure: or httponly: "
        "false pair in a call or assignment whose text before it names a cookie or session "
        "(cookies[:id] = {...}, set_cookie, session_store, Rack::Session::Cookie). Without "
        "Secure the cookie is also sent over plain HTTP; without HttpOnly page scripts can read "
        "it, so a cross-site scripting bug can steal the session (CWE-1004). Flags left out are "
        "not reported.",
        "Set secure: true and httponly: true (and same_site) on session and login cookies, and "
        "serve the site over HTTPS (config.force_ssl = true).",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "rb.tls_old_version": _rb(
        Severity.MEDIUM,
        "CWE-326",
        "An old TLS or SSL version is chosen: ssl_version, min_version or max_version set (as a "
        "setting or a hash pair, also a version: pair) to :TLSv1, :TLSv1_1, :SSLv2 or :SSLv3 "
        "(also their _client and _server forms), :TLS1, :TLS1_1, :SSL2, :SSL3 or "
        "OpenSSL::SSL::TLS1_VERSION, TLS1_1_VERSION, SSL2_VERSION or SSL3_VERSION, or an "
        "SSLContext made with one. These versions have known attacks and are turned off by "
        "modern clients and servers.",
        "Leave the version unset, or set min_version to OpenSSL::SSL::TLS1_2_VERSION or later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "rb.weak_cipher": _rb(
        Severity.MEDIUM,
        "CWE-327",
        "OpenSSL::Cipher.new is given a DES, triple DES, DESX, RC2, RC4, Blowfish, CAST5, IDEA "
        "or SEED method or any -ecb method, written out, or OpenSSL::Cipher::DES, RC2, RC4, BF, "
        "CAST5, IDEA or SEED is made, or another OpenSSL::Cipher:: class is made with :ECB. "
        "These ciphers are broken or too weak, and ECB shows patterns in the data.",
        "Use OpenSSL::Cipher.new('aes-256-gcm') with a new random IV for every message, or "
        "RbNaCl's SecretBox.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "rb.bind_all_interfaces": _rb(
        Severity.INFO,
        "CWE-1327",
        "A server is set to listen on every network interface: Sinatra's set :bind, Puma's "
        "bind or a socket's bind, TCPServer.new or open, or a Host:, host:, BindAddress: or "
        "bind: pair is given '0.0.0.0' or '::' (or Puma's tcp://0.0.0.0: form); a host: pair "
        "in a client's options counts too. Anyone who can reach the machine can then reach the "
        "service. It is normal for servers and inside containers, so this is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "rb.jwt_no_verify": _rb(
        Severity.HIGH,
        "CWE-347",
        "ruby-jwt's JWT.decode is called with false as its third argument (verify off) or with "
        "algorithm: or algorithms: 'none', or JWT.encode makes a token with 'none'. The "
        "token's signature is then not checked (or there is none), so anyone can write a token "
        "that is accepted.",
        "Verify every token: JWT.decode(token, key, true, algorithm: 'HS256') with the "
        "algorithm you use, and never turn verification off or allow 'none'.",
        "TERVON found a JSON Web Token read without checking its signature.",
    ),
}

_RS_LIMITS = (
    " TERVON matches each call as written in the Rust syntax tree, an associated function by "
    "its path's last name and a method by its name on any receiver; it does not follow values "
    "across statements or files, resolve use aliases or expand macros (it reads only the "
    "strings and names in a macro's arguments), and it did not run the code."
)
_RS_BUILT = (
    "a format! call built from parts: its format string has an inline {name} placeholder or "
    "its other arguments hold a lower-case name (a variable, field, function or method) or "
    "self (TERVON does not check what the value holds)"
)


def _rs(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return _code(severity, cwe, explanation, remediation, plain, _RS_LIMITS)


RULES |= {
    "rust.unsafe_block": _rs(
        Severity.INFO,
        "CWE-242",
        "An unsafe block is used (each line is reported; TERVON does not check what it does; "
        "unsafe fn, unsafe impl and unsafe code inside a macro are not reported). It turns off "
        "some of Rust's memory checks for that code, so a mistake there can read or write the "
        "wrong memory. It is normal in low-level code and bindings, so this is listed only.",
        "Keep unsafe blocks small, write down why each one is sound (a SAFETY: comment), and "
        "use a checked API where one exists.",
        "TERVON listed an unsafe block, where Rust's memory checks are turned off.",
    ),
    "rust.shell_command": _rs(
        Severity.HIGH,
        "CWE-78",
        "Command::new starts a shell (sh, bash, zsh, dash, ksh, fish, cmd, powershell or pwsh, "
        "also with a path) and, in the same call chain, an arg or args gives it exactly -c, "
        "-lc, -ec, -Command or /C (any case; combined flags such as -xc are not read) "
        "followed by an argument that is not written out (it holds a lower-case name, or is a "
        "format! call that does). The shell reads that text as a command, so if "
        "any part comes from outside, an attacker can change the command or add their own. "
        "Command::new of any other program is not reported.",
        'Run the program itself, Command::new("git").arg("log").arg(r), so no shell reads '
        "the arguments, and check every argument against what you expect.",
        "TERVON found code that runs a shell command built from text that can change.",
    ),
    "rust.tls_verify_off": _rs(
        Severity.HIGH,
        "CWE-295",
        "Certificate checks are turned off: danger_accept_invalid_certs(true) or "
        "danger_accept_invalid_hostnames(true) (reqwest, native-tls), or OpenSSL's "
        "set_verify(SslVerifyMode::NONE) in a file that makes client connections (it names "
        "SslConnector or tls_client). Anyone on the network path can then read or change the "
        "traffic.",
        "Leave verification on (the default). For a private certificate authority, add its "
        "certificate with add_root_certificate or the connector's CA file.",
        "TERVON found a connection that does not check the server's certificate.",
    ),
    "rust.weak_hash": _rs(
        Severity.MEDIUM,
        "CWE-327",
        "MD5 or SHA-1 is used: an md5:: function (md5::compute), a function of the Md5 or "
        "Sha1 type (Md5::new, Sha1::digest), MessageDigest::md5() or sha1(), or "
        "openssl::sha::sha1. Both are broken for security uses such as passwords, signatures "
        "or integrity checks.",
        "Use SHA-256 or stronger (sha2::Sha256, MessageDigest::sha256()); for passwords use a "
        "password hash such as argon2 or bcrypt.",
        "TERVON found a weak hash function (MD5 or SHA-1).",
    ),
    "rust.sql_format": _rs(
        Severity.HIGH,
        "CWE-89",
        "The first argument of a query call (sqlx query, query_as, query_scalar, raw_sql, "
        "diesel sql_query, or a query, execute, execute_batch, batch_execute, simple_query, "
        "query_one, query_opt, query_raw, query_row, query_map, prepare or prepare_cached "
        "method on any receiver) is "
        + _RS_BUILT
        + ", also under & or .as_str(). If any part comes from outside, an attacker can change "
        "the query. sqlx's query! macros are checked when the program is built and are not "
        "reported.",
        'Use placeholders and pass the values separately: sqlx::query("... WHERE id = $1")'
        ".bind(id), rusqlite params![], or sqlx::query! with the values as arguments.",
        "TERVON found what looks like a database query built by putting text into it, which "
        "can allow SQL injection.",
    ),
    "rust.bind_all_interfaces": _rs(
        Severity.INFO,
        "CWE-1327",
        "A server is set to listen on every network interface: TcpListener::bind, "
        "UdpSocket::bind or Server::bind, a bind, bind_rustls or bind_openssl method (actix) "
        'or warp\'s run, or SocketAddr::from or new, is given "0.0.0.0" or "[::]" (with a '
        "port, in a tuple or parsed), [0, 0, 0, 0] or Ipv4Addr::UNSPECIFIED. Anyone who can "
        "reach the machine can then reach the service. It is normal for servers and inside "
        "containers, so this is listed only.",
        "Listen on 127.0.0.1 unless the service must be reached from other machines, and put "
        "it behind a firewall or proxy when it must.",
        "TERVON listed a server set to listen on every network interface.",
    ),
    "rust.cors_any_origin_credentials": _rs(
        Severity.HIGH,
        "CWE-942",
        "Cross-origin access is open to every origin with credentials: actix-cors "
        "Cors::permissive() or tower-http CorsLayer::very_permissive() (both allow "
        "credentials), or an any-origin setting (as for rust.cors_any_origin) in a file that "
        "also allows credentials (allow_credentials(true), supports_credentials() or an "
        "Access-Control-Allow-Credentials header, anywhere in the file, comments included). "
        "Any web site a signed-in user visits can then send requests with the user's cookies "
        "and read the answers.",
        "List the exact origins that may call the service, and allow credentials only for those.",
        "TERVON found cross-origin access open to every web site with the user's cookies.",
    ),
    "rust.cors_any_origin": _rs(
        Severity.LOW,
        "CWE-942",
        "Cross-origin access is open to every origin: tower-http CorsLayer::permissive() or "
        "allow_origin(Any), AllowOrigin::any() or mirror_request(), actix-cors "
        'allow_any_origin(), allowed_origin("*") or send_wildcard(), or an '
        'Access-Control-Allow-Origin header set to "*" (header, insert, insert_header, '
        "append_header or append). Any web site can read the answers; that is fine for public "
        "data, not for anything private.",
        "List the exact origins that may call the service, unless the data is public.",
        "TERVON found cross-origin access open to every web site.",
    ),
    "rust.cookie_insecure": _rs(
        Severity.MEDIUM,
        "CWE-614",
        "A cookie's Secure or HttpOnly flag is written out as false: set_secure, "
        "set_http_only, with_secure or with_http_only (tower-sessions), cookie_secure or "
        "cookie_http_only (actix-session) given false, or secure(false) or http_only(false) "
        "where the 500 bytes before name a cookie or session (Cookie::build). Without Secure "
        "the cookie is also sent over plain HTTP; without HttpOnly page scripts can read it, "
        "so a cross-site scripting bug can steal the session (CWE-1004). Flags left out are "
        "not reported.",
        "Set secure(true) and http_only(true) (and same_site) on session and login cookies, "
        "and serve the site over HTTPS.",
        "TERVON found a cookie with its Secure or HttpOnly protection turned off.",
    ),
    "rust.tls_old_version": _rs(
        Severity.MEDIUM,
        "CWE-326",
        "An old TLS or SSL version is chosen: OpenSSL's set_min_proto_version or "
        "set_max_proto_version given SslVersion::TLS1, TLS1_1 or SSL3, or native-tls "
        "min_protocol_version or max_protocol_version given Protocol::Tlsv10, Tlsv11 or "
        "Sslv3. These versions have known attacks and are turned off by modern clients and "
        "servers (rustls does not offer them).",
        "Leave the version unset, or set the minimum to TLS 1.2 (SslVersion::TLS1_2, "
        "Protocol::Tlsv12) or later.",
        "TERVON found an old, weak TLS or SSL version.",
    ),
    "rust.weak_cipher": _rs(
        Severity.MEDIUM,
        "CWE-327",
        "A weak cipher or ECB mode is used: OpenSSL's Cipher::des_*, rc2_*, rc4, bf_*, "
        "cast5_*, idea_* or seed_* or any *_ecb cipher, a function of a RustCrypto Des, "
        "TdesEde2, TdesEde3, TdesEee2, TdesEee3, Rc2, Rc4, Blowfish, Cast5 or Idea type (with "
        "its crate in the path, such as des::Des::new, or a use des:: line in the file), or "
        "ecb::Encryptor or Decryptor (or a mode's Encryptor or Decryptor of one of those "
        "types). These ciphers are broken or too weak, and ECB shows patterns in the data.",
        "Use an authenticated cipher such as AES-GCM (aes-gcm, Cipher::aes_256_gcm()) or "
        "ChaCha20-Poly1305 with a new random nonce for every message.",
        "TERVON found a weak or badly configured cipher.",
    ),
    "rust.jwt_no_verify": _rs(
        Severity.HIGH,
        "CWE-347",
        "jsonwebtoken's Validation::insecure_disable_signature_validation() is called, or "
        "dangerous_insecure_decode (older versions) reads a token. The token's signature is "
        "then not checked, so anyone can write a token that is accepted.",
        "Verify every token: decode::<Claims>(&token, &key, &Validation::new(Algorithm::HS256)) "
        "with the algorithm you use, and never turn signature checks off.",
        "TERVON found a JSON Web Token read without checking its signature.",
    ),
}

_NET_LIMITS = (
    " TERVON reads only the start of each string literal, as written (not comments, not "
    "addresses later in the text, not addresses built from parts or read from settings), and "
    "it did not run the code or connect to the address."
)


def _net(severity: Severity, cwe: str, explanation: str, remediation: str, plain: str) -> Rule:
    return Rule(severity, cwe, "network", explanation + _NET_LIMITS, remediation, plain)


RULES |= {
    "net.cleartext_url": _net(
        Severity.LOW,
        "CWE-319",
        "A string starts with an ftp:// or telnet:// address on a host that is not local "
        "(localhost, 127.x.x.x, ::1, 0.0.0.0, example.com, .org and .net and names ending in "
        ".test, .local, .example, .invalid or .localhost are local). FTP and Telnet send "
        "everything, passwords included, as clear text, so anyone on the network path can read "
        "or change it.",
        "Use an encrypted protocol instead: SFTP or FTPS for files, SSH for remote shells.",
        "TERVON found an FTP or Telnet address, which sends data and passwords unencrypted.",
    ),
    "net.plain_http": _net(
        Severity.INFO,
        "CWE-319",
        "A string starts with an http:// address on a host that is not local (as for "
        "net.cleartext_url) and is not a schema, namespace or XML parser feature name "
        "(www.w3.org, schemas.*, purl.org, xmlns.com, ns.adobe.com, xml.org, apache.org/xml/, "
        "or an xmlns value). Plain HTTP is not encrypted; "
        "it is common for links and documentation, so this is listed only.",
        "Use https:// where the program sends or fetches data over the address.",
        "TERVON listed an unencrypted http:// address written in the code.",
    ),
    "net.private_ip": _net(
        Severity.INFO,
        "CWE-1051",
        "A string is a private IPv4 address (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16), "
        "with or without a port, or starts with an address on one. An address written into the "
        "code ties it to one network and breaks when that changes; it is common in examples and "
        "local setups, so this is listed only.",
        "Read addresses from configuration or the environment instead of writing them in the code.",
        "TERVON listed a private network address written in the code.",
    ),
}

RULES["net.cleartext_url.test_path"] = RULES["net.cleartext_url"]._replace(
    severity=Severity.INFO,
    plain=RULES["net.cleartext_url"].plain
    + " It is in a test, spec, fixture, example or docs folder or a Ruby test file, where "
    "addresses are usually test data.",
)

# Shown as network findings, like net.* (display only; severity and text are unchanged).
_NETWORK_FAMILIES = (
    "bind_all_interfaces",
    "cors_any_origin_credentials",
    "cors_any_origin",
    "tls_old_version",
    "cookie_insecure",
)
for _id in [i for i in RULES if i.split(".")[1] in _NETWORK_FAMILIES]:
    RULES[_id] = RULES[_id]._replace(category="network")
