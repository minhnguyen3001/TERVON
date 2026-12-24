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
_IN_TEST_PATH = " It is in a test, fixture, example or docs folder, so it may be a placeholder."

RULES |= _SECRETS
# The lowered twin the engine picks for a file under a test, fixture, example or docs folder
# (secrets.py adds the suffix); pinned like any other rule.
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
        "file with any folder in its path named test, tests, fixtures, examples or docs (also "
        "inside src/main), it is listed as INFO.",
        "Use java.security.SecureRandom wherever the number must be hard to guess.",
        "TERVON found a predictable random number generator; it matters if it makes tokens, "
        "passwords or keys.",
    ),
}

# Under a test, fixture, example or docs folder (patterns hits go through the engine's
# _TEST_TWINS), one severity lower: there predictable numbers are usually test data.
RULES["java.insecure_random.test_path"] = RULES["java.insecure_random"]._replace(
    severity=Severity.INFO,
    plain=RULES["java.insecure_random"].plain
    + " It is in a test, fixture, example or docs folder, where predictable numbers are "
    "usually test data.",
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
