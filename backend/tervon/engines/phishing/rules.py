"""The single table of phishing rule ids, severities and fixed plain-words text.

Plain text and explanations are fixed vocabulary: never built from the analysed content.
The offending value goes only into a finding's evidence.
"""

from typing import NamedTuple

from tervon.engines.base import Severity


class Rule(NamedTuple):
    severity: Severity
    plain: str
    explanation: str


REMEDIATION = (
    "Do not sign in or enter payment details through this link. Open the service by typing "
    "its known address yourself, and report the message to whoever runs your mail."
)

RULES: dict[str, Rule] = {
    "url.userinfo": Rule(
        Severity.HIGH,
        "The link hides its real destination: the part before the @ sign is not where it goes.",
        "The URL has a user@ part before the host. Browsers go to the host after the @, so the "
        "text before it can imitate a trusted site.",
    ),
    "url.ip_host": Rule(
        Severity.MEDIUM,
        "The link goes to a bare number address instead of a named website.",
        "The URL host is an IP address literal. Real services rarely send people to raw IP "
        "addresses.",
    ),
    "url.punycode": Rule(
        Severity.MEDIUM,
        "The web address uses special international letters that can look like a familiar name.",
        "A host label is punycode (xn--) and shows as different characters when decoded.",
    ),
    "url.mixed_script": Rule(
        Severity.HIGH,
        "The web address mixes letters from different alphabets, a common trick to copy a name.",
        "A host label mixes writing systems (for example Latin with Cyrillic), which is how "
        "look-alike addresses are made.",
    ),
    "url.brand_in_subdomain": Rule(
        Severity.HIGH,
        "The link puts a well-known brand name in front of a website that does not belong to it.",
        "A known brand's name is a label of the host, but the registered domain is not one of "
        "that brand's domains.",
    ),
    "url.brand_lookalike": Rule(
        Severity.HIGH,
        "The web address is spelled almost like a well-known brand, but it is not the brand.",
        "The registered domain's name is one character or one look-alike swap (rn/m, 0/o, 1/l, "
        "vv/w) away from a known brand's name, and it is not that brand's domain.",
    ),
    "url.subdomain_depth": Rule(
        Severity.LOW,
        "The web address is unusually long, with many parts before the real website name.",
        "Five or more labels sit left of the registered domain, which can push the real site "
        "name out of view.",
    ),
    "url.shortener": Rule(
        Severity.LOW,
        "The link uses a link-shortening service, so its real destination is hidden.",
        "The registered domain is a known URL shortener. TERVON does not follow links, so the "
        "destination was not checked.",
    ),
    "url.credential_over_http": Rule(
        Severity.MEDIUM,
        "The link looks like a sign-in page but does not use an encrypted connection.",
        "The scheme is plain http and the path or query contains a sign-in word such as login, "
        "password or verify.",
    ),
    "url.odd_port": Rule(
        Severity.LOW,
        "The link uses an unusual connection number (port) that normal websites rarely need.",
        "The URL names an explicit port other than 80 or 443.",
    ),
    "url.script_scheme": Rule(
        Severity.HIGH,
        "The link runs code or carries a hidden page instead of opening a website.",
        "The link scheme is javascript: or data:, which run script or embed a whole page in the "
        "link itself.",
    ),
    "url.embedded_redirect": Rule(
        Severity.MEDIUM,
        "The link carries another web address inside it and may send you on to a different site.",
        "A query value is itself a URL whose registered domain differs from the outer link's.",
    ),
    "engine.truncated": Rule(
        Severity.INFO,
        "More warning signs were found than can be listed; only the first 200 are shown.",
        "The phishing engine stops listing findings at 200 per analysis.",
    ),
}
