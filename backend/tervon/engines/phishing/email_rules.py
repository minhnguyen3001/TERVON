"""Email header, MIME and HTML rules: which (rule id, offending value) pairs an input triggers.

Bounded work on untrusted input: at most 500 headers of 10,000 characters, MIME depth 10,
200 parts and 2 MB of text per body part or HTML file; anything past a bound is skipped and
reported once as email.truncated. HTML is read by a small forward-only scanner instead of
html.parser, which is quadratic on inputs like "<a x<a x..." (measured on Python 3.12: 100 KB
took over a minute). Every regex here uses possessive quantifiers, and the scan position only
moves forward, so time is linear in the text length.
"""

import html
import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from tervon.engines.base import AnalysisInput
from tervon.engines.phishing.links import BRAND_LABELS
from tervon.intake.domains import registered_domain, to_ascii
from tervon.intake.indicators import IndicatorKind, decode_text, extract_indicators
from tervon.intake.types import InputType

if TYPE_CHECKING:  # email.message imports socket; see _email
    from email.message import Message

MAX_HEADERS = 500
MAX_HEADER_CHARS = 10_000
MAX_DEPTH = 10
MAX_PARTS = 200
MAX_TEXT = 2 * 1024 * 1024  # bytes of an HTML file, or of all body parts of one email together
# The stdlib parser costs (lines x open boundaries) before any depth check can run (900 nested
# parts and 600k lines took 29 s), so more boundary declarations than this skip the body.
MAX_BOUNDARIES = 2 * MAX_DEPTH
# Measured: about 6.4 s per 1e8 (lines x boundaries); this keeps parsing near 1.5 s.
MAX_LINE_WORK = 20_000_000
_MAX_ANCHOR_TEXT = 2048
MAX_LINKS = 2000  # body links; the engine checks at most this many
_NO_URL_WS = str.maketrans("", "", "\t\n\r")  # browsers drop these from URLs

Hit = tuple[str, str]
TRUNCATED: Hit = ("email.truncated", "Some content was past a size or nesting limit.")

# Small fixed English lists, matched lowercase on whitespace-collapsed text.
_URGENCY = ("urgent", "immediately", "within 24 hours", "within 48 hours", "final notice",
            "final warning", "action required", "will be suspended", "has been suspended",
            "will be closed", "will be locked", "has been locked", "unusual activity",
            "suspicious activity", "expires today", "last chance")  # fmt: skip
_CREDENTIAL = ("verify your account", "verify your identity", "confirm your account",
               "confirm your identity", "confirm your password", "update your password",
               "reset your password", "enter your password", "your login details",
               "your credentials", "update your payment", "confirm your payment",
               "update your billing", "sign in to confirm", "log in to confirm")  # fmt: skip

_RISKY_EXT = frozenset("html htm iso img lnk js vbs exe scr hta docm dotm xlsm xltm xlam pptm "
                       "potm ppam ppsm sldm".split())  # fmt: skip
_DOC_EXT = frozenset("pdf doc docx xls xlsx ppt pptx txt rtf csv jpg jpeg png gif".split())

_AUTH_FAIL = re.compile(r"\b(?:spf|dkim|dmarc)\s*+=\s*+fail\b", re.IGNORECASE)
_WORD = re.compile(r"[a-z0-9]++")
_TAG_NAME = re.compile(r"(/?)([a-zA-Z][^\s/>]*+)")
_ATTR = re.compile(r"""[\s/]*+([^\s/>="']++)(?:\s*+=\s*+("[^"]*+"|'[^']*+'|[^\s>]*+))?""")
_RAW_END = {
    "script": re.compile(r"</script", re.IGNORECASE),
    "style": re.compile(r"</style", re.IGNORECASE),
}


def email_html_rules(item: AnalysisInput) -> tuple[list[Hit], list[str]]:
    """Hits for an email or an HTML file, and the http(s) links found in decoded email bodies
    (base64 or quoted-printable bodies hide them from indicator extraction) and in hrefs
    (extraction drops long ones and ones with control characters). Never raises."""
    hits: list[Hit] = []
    links: list[str] = []
    if item.input_type is InputType.EMAIL:
        _email(item.data, hits, links)
    elif item.input_type in (InputType.FILE, InputType.DOCUMENT) and _is_html(item):
        if len(item.data) > MAX_TEXT:
            hits.append(TRUNCATED)
        _scan_html(decode_text(item.data[:MAX_TEXT]), hits, links, None)
    return hits, links


def _is_html(item: AnalysisInput) -> bool:
    if (item.filename or "").lower().endswith((".html", ".htm", ".xhtml")):
        return True
    head = decode_text(item.data[:1024]).lower()
    return "<html" in head or "<!doctype html" in head


def _email(data: bytes, hits: list[Hit], links: list[str]) -> None:
    # Imported here: email.parser imports socket (never used for I/O), and importing the engine
    # must not load network modules.
    from email import policy
    from email.parser import BytesParser

    parser = BytesParser(policy=policy.compat32)
    try:
        # Every declaration contains the word, however its separator is spelled; the parser
        # splits lines on \r as well as \n. Both counts may over-count, never under-count.
        boundaries = data.lower().count(b"boundary")
        lines = data.count(b"\n") + data.count(b"\r")
        if boundaries > MAX_BOUNDARIES or boundaries * lines > MAX_LINE_WORK:
            raise RecursionError("too many MIME boundaries for the line count")
        msg = parser.parsebytes(data)
    except Exception:  # untrusted input; RecursionError past ~1000 nested parts
        hits.append(TRUNCATED)
        msg = parser.parsebytes(data, headersonly=True)
    heads: dict[str, list[str]] = {}
    items = list(msg.raw_items())  # items() turns non-ASCII values into mangled Header objects
    if len(items) > MAX_HEADERS:
        hits.append(TRUNCATED)
    for name, raw in items[:MAX_HEADERS]:
        value = _clean(str(raw).replace("\r", "").replace("\n", ""))  # unfold
        if len(value) > MAX_HEADER_CHARS:
            hits.append(TRUNCATED)
            continue
        heads.setdefault(name.lower(), []).append(value)
    _header_rules(heads, hits)
    words = [_decoded(v) for v in heads.get("subject", [])]
    _walk(msg, hits, links, words)
    text = " ".join(" ".join(words).lower().split())
    urgent = next((p for p in _URGENCY if p in text), None)
    asks = next((p for p in _CREDENTIAL if p in text), None)
    if urgent and asks:
        hits.append(("email.urgent_credential_request", f"urgency: {urgent}; request: {asks}"))


def _header_rules(heads: dict[str, list[str]], hits: list[Hit]) -> None:
    from email.utils import getaddresses

    for value in heads.get("authentication-results", []):
        if _AUTH_FAIL.search(value):
            claim = f"Authentication-Results (this header can be forged by the sender): {value}"
            hits.append(("email.auth_failed_claim", claim))
    if "from" not in heads:
        return
    frm = heads["from"][0]
    name, addr = _address(frm)
    own = _addr_reg(addr)
    if own is None:
        return
    if _names_other_site(_decoded(name), own):
        hits.append(("email.display_name_mismatch", _decoded(frm)))
    for header, rule in (("reply-to", "email.reply_to_mismatch"),
                         ("return-path", "email.return_path_mismatch")):  # fmt: skip
        for value in heads.get(header, []):
            addrs = [a for _, a in getaddresses([value]) if "@" in a] or [_address(value)[1]]
            regs = {_addr_reg(a) for a in addrs} - {None, own}
            if regs:
                hits.append((rule, value))


def _address(value: str) -> tuple[str, str]:
    """(display name, address). Strict parsing refuses odd display names that mail clients
    still show, so fall back to the text before and inside the last <...>."""
    from email.utils import getaddresses

    name, addr = (getaddresses([value]) or [("", "")])[0]
    if "@" not in addr and "<" in value:
        name, _, rest = value.rpartition("<")
        addr = rest.split(">", 1)[0].strip()
    return name, addr


def _names_other_site(name: str, own: str) -> bool:
    for token in name.split():
        if "@" in token:
            reg = _reg(token.rsplit("@", 1)[1].strip("<>()[]\"',;:"))
            if reg and reg != own:
                return True
    return any(own not in BRAND_LABELS.get(w, (own,)) for w in _WORD.findall(name.lower()))


def _walk(msg: "Message", hits: list[Hit], links: list[str], words: list[str]) -> None:
    from email.message import Message

    stack: list[tuple[Message, int]] = [(msg, 0)]
    parts = 0
    budget = MAX_TEXT  # body text bytes left for all parts together
    while stack:
        part, depth = stack.pop()
        parts += 1
        if parts > MAX_PARTS:
            hits.append(TRUNCATED)
            return
        if depth > MAX_DEPTH:
            hits.append(TRUNCATED)
            continue
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                stack.extend((p, depth + 1) for p in reversed(payload) if isinstance(p, Message))
            continue
        try:
            filename = _clean(part.get_filename() or "")
        except Exception:  # malformed RFC 2231 parameters
            filename = ""
        if filename and _risky(filename):
            hits.append(("email.risky_attachment", filename))
        ctype = part.get_content_type()
        if ctype == "text/html" or (ctype == "text/plain" and not filename):
            text, used = _payload_text(part, hits, budget)
            budget -= used
            if ctype == "text/html":
                _scan_html(text, hits, links, words)
            else:
                words.append(text)
                if len(links) < MAX_LINKS:  # bounded: extraction keeps at most 2000 per call
                    found = extract_indicators(InputType.FILE, None, text.encode())
                    links.extend(i.value for i in found if i.kind == IndicatorKind.URL)


def _payload_text(part: "Message", hits: list[Hit], budget: int) -> tuple[str, int]:
    """The part's decoded text, at most `budget` bytes of it, and the bytes used."""
    try:
        raw = part.get_payload(decode=True)
        charset = part.get_content_charset() or "utf-8"
    except Exception:
        return "", 0
    if not isinstance(raw, bytes):
        return "", 0
    if len(raw) > budget:
        hits.append(TRUNCATED)
        raw = raw[: max(budget, 0)]
    try:
        return raw.decode(charset, errors="replace"), len(raw)
    except (LookupError, ValueError):  # unknown or non-text charset name such as rot13
        return raw.decode("utf-8", errors="replace"), len(raw)


def _risky(filename: str) -> bool:
    exts = filename.strip().rstrip(". ").lower().rsplit("/", 1)[-1].split(".")[1:]
    if not exts:
        return False
    if exts[-1] in _RISKY_EXT:
        return True
    return len(exts) >= 2 and exts[-2] in _DOC_EXT and exts[-1] != exts[-2]


def _scan_html(text: str, hits: list[Hit], links: list[str], words: list[str] | None) -> None:
    """Find anchors, forms and iframes in one forward pass. `words` (emails only) collects the
    visible text; a form is only a finding in an email, so it is checked only then."""
    anchor: list[str] | None = None
    anchor_len = 0
    href = ""
    pos = 0

    def visible(segment: str) -> None:
        nonlocal anchor_len
        if segment and (words is not None or anchor is not None):
            segment = html.unescape(segment)
            if words is not None:
                words.append(segment)
            if anchor is not None and anchor_len < _MAX_ANCHOR_TEXT:
                anchor.append(segment)
                anchor_len += len(segment)

    while (i := text.find("<", pos)) >= 0:
        visible(text[pos:i])
        pos = i + 1
        if text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            if end < 0:
                return _close_anchor(anchor, href, hits)
            pos = end + 3
            continue
        if text.startswith(("<!", "<?"), i):  # doctype, CDATA or processing instruction
            end = text.find(">", i)
            if end < 0:
                return _close_anchor(anchor, href, hits)
            pos = end + 1
            continue
        m = _TAG_NAME.match(text, i + 1)
        if m is None:
            continue
        attrs: dict[str, str] = {}
        k = m.end()
        while (a := _ATTR.match(text, k)) is not None:
            k = a.end()
            value = a[2] or ""
            if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
                value = value[1:-1]
            attrs.setdefault(a[1].lower(), html.unescape(value))
        end = text.find(">", k)
        if end < 0:  # an unclosed tag swallows the rest, as in a browser
            return _close_anchor(anchor, href, hits)
        pos = end + 1
        closing, name = m[1] == "/", m[2].lower()
        if name == "a":
            _close_anchor(anchor, href, hits)
            anchor = None
            if not closing:
                anchor, anchor_len, href = [], 0, attrs.get("href", "").strip()
                low = href.translate(_NO_URL_WS).lower()
                if low.startswith(("http://", "https://")):
                    links.append(href)
                elif low.startswith("javascript:") or (
                    low.startswith("data:") and "/" in low[5:].split(",")[0].split(";")[0]
                ):
                    hits.append(("url.script_scheme", href.translate(_NO_URL_WS)))
        elif closing:
            continue
        elif name == "form" and words is not None:
            hits.append(("html.form_in_email", attrs.get("action") or "<form>"))
        elif name == "iframe" and _hidden(attrs):
            hits.append(("html.hidden_frame", attrs.get("src") or "<iframe>"))
        elif name in _RAW_END:  # script or style text is not visible and holds no tags
            raw_end = _RAW_END[name].search(text, pos)
            if raw_end is None:
                return _close_anchor(anchor, href, hits)
            pos = raw_end.start()
    visible(text[pos:])
    _close_anchor(anchor, href, hits)


def _hidden(attrs: dict[str, str]) -> bool:
    style = "".join(attrs.get("style", "").lower().split())
    rules = {  # last declaration wins
        name: value.removesuffix("!important")
        for name, _, value in (d.partition(":") for d in style.split(";"))
    }
    sizes = [attrs.get(k, "").strip().lower() for k in ("width", "height")]
    sizes += [rules.get(k, "") for k in ("width", "height")]
    hidden = rules.get("display") == "none" or rules.get("visibility") == "hidden"
    return hidden or any(s in ("0", "0px") for s in sizes)


def _close_anchor(anchor: list[str] | None, href: str, hits: list[Hit]) -> None:
    if anchor is None:
        return
    shown = " ".join("".join(anchor).split())
    if not shown or " " in shown:
        return
    shown_reg = _shown_reg(shown)
    target = _href_host(href)
    if shown_reg and target and (_reg(target) or target) != shown_reg:
        hits.append(("html.link_text_mismatch", f"{shown} -> {href}"))


def _shown_reg(shown: str) -> str | None:
    shown = shown.strip(".,;:!?()[]<>\"'")
    host = _href_host(shown) if "://" in shown else shown.split("/")[0].split("?")[0]
    if not host or "@" in host or "." not in host:
        return None
    return _reg(host)


def _href_host(href: str) -> str | None:
    try:
        parts = urlsplit(href)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https", ""):
        return None
    return host.rstrip(".") if host else None


def _addr_reg(addr: str) -> str | None:
    return _reg(addr.rsplit("@", 1)[1]) if "@" in addr else None


def _reg(host: str) -> str | None:
    host = host.strip().rstrip(".").lower()
    ascii_host = to_ascii(host) if host else None
    return registered_domain(ascii_host) if ascii_host else None


def _decoded(value: str) -> str:
    """RFC 2047 encoded words decoded; the value unchanged if they do not decode."""
    from email.header import decode_header, make_header

    if "=?" not in value:  # make_header would mangle raw non-ASCII text
        return value
    try:
        return _clean(str(make_header(decode_header(value))))
    except Exception:  # unknown charset, bad base64, malformed encoded word
        return value


def _clean(value: str) -> str:
    """The parser keeps undecodable header bytes as lone surrogates; make them real text."""
    try:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:  # a surrogate outside the escape range
        return value.encode("utf-8", "replace").decode("utf-8")
