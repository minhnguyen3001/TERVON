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
    "email.display_name_mismatch": Rule(
        Severity.HIGH,
        "The sender's name shows a well-known brand or another address, but the email came "
        "from a different website.",
        "The From display name contains an email address or a known brand name whose domain "
        "differs from the From address's registered domain.",
    ),
    "email.reply_to_mismatch": Rule(
        Severity.MEDIUM,
        "If you reply, your answer goes to a different website than the one the email came from.",
        "The Reply-To address's registered domain differs from the From address's.",
    ),
    "email.return_path_mismatch": Rule(
        Severity.LOW,
        "The email's return address belongs to a different website than its sender. Mailing "
        "services often do this, so on its own it is a weak sign.",
        "The Return-Path address's registered domain differs from the From address's.",
    ),
    "email.auth_failed_claim": Rule(
        Severity.MEDIUM,
        "A mail server's note inside the email says a sender check failed.",
        "An Authentication-Results header reports spf, dkim or dmarc as fail. TERVON did not "
        "verify this header, and a sender can write a fake one.",
    ),
    "html.link_text_mismatch": Rule(
        Severity.HIGH,
        "A link shows one web address but actually goes to a different website.",
        "An anchor's visible text is a URL or domain whose registered domain differs from the "
        "registered domain of its href.",
    ),
    "html.form_in_email": Rule(
        Severity.MEDIUM,
        "The email contains a form to fill in. Real companies rarely ask you to type details "
        "into an email.",
        "The HTML body of the email contains a <form> element.",
    ),
    "email.urgent_credential_request": Rule(
        Severity.MEDIUM,
        "The message pressures you to act quickly and asks you to sign in or confirm details.",
        "The text contains both an urgency phrase and a sign-in or details request phrase from "
        "TERVON's fixed English phrase lists.",
    ),
    "email.risky_attachment": Rule(
        Severity.MEDIUM,
        "The email has an attachment of a type often used to deliver harmful files.",
        "An attachment name ends in an extension such as .html, .iso, .img, .lnk, .js, .vbs, "
        ".exe or a macro Office format, or has a document extension followed by another one.",
    ),
    "html.hidden_frame": Rule(
        Severity.MEDIUM,
        "The content loads another web page in an invisible frame.",
        "An iframe has zero width or height, or is styled display:none.",
    ),
    "page.password_form_cross_domain": Rule(
        Severity.HIGH,
        "The page asks for a password but sends it to a different website.",
        "A form with a password field submits to a registered domain other than the page's own "
        "(as reported by the TERVON plug-in).",
    ),
    "page.password_form_http": Rule(
        Severity.HIGH,
        "The page asks for a password and sends it without an encrypted connection.",
        "A form with a password field submits over plain http (as reported by the TERVON plug-in).",
    ),
    "page.hidden_frame": Rule(
        Severity.MEDIUM,
        "The page loads another web page in an invisible frame.",
        "The page has a hidden or zero-size frame (as reported by the TERVON plug-in).",
    ),
    "page.mostly_external_links": Rule(
        Severity.LOW,
        "Most links on the page go to other websites. Copied sign-in pages often look like this, "
        "but so do many normal pages, so on its own it is a weak sign.",
        "At least 10 links, and at least 80 percent of them point to a registered domain other "
        "than the page's own (as reported by the TERVON plug-in).",
    ),
    "email.truncated": Rule(
        Severity.INFO,
        "Part of this input was too large or too deeply nested to check, so that part was skipped.",
        "Limits: 500 headers, 10,000 characters per header, MIME depth 10, 200 parts and 2 MB of "
        "HTML or body text. Anything past a limit was not checked.",
    ),
    "engine.truncated": Rule(
        Severity.INFO,
        "More warning signs were found than can be listed; the 200 most serious are shown.",
        "The phishing engine stops listing findings at 200 per analysis.",
    ),
}
