"""Page rules: which (rule id, evidence) pairs a page input triggers, and the page URL.

The payload is the canonical JSON {"features", "url"} the API stored after validating the
features schema; anything unexpected yields nothing. Evidence is the page host plus fixed words
and numbers, never page text. Never raises.
"""

import json
from urllib.parse import urlsplit

Hit = tuple[str, str]

_MIN_LINKS = 10
# external / links >= 0.8, in integers so 8 of 10 is exactly on the line.
_RATIO_NUM, _RATIO_DEN = 4, 5


def page_rules(data: bytes) -> tuple[list[Hit], str | None]:
    try:
        page = json.loads(data)
        url, feats = page["url"], page["features"]
        if not isinstance(url, str):
            return [], None
        host = urlsplit(url).hostname or "page"
        hits: list[Hit] = []
        for n, form in enumerate(feats["forms"], 1):
            if form["has_password_field"] is not True:
                continue
            if form["action_same_registered_domain"] is False:
                where = "sends to another registered domain"
                hits.append(("page.password_form_cross_domain", f"{host}: form {n} {where}"))
            if form["action_scheme"] == "http":
                hits.append(("page.password_form_http", f"{host}: form {n} sends over http"))
        if feats["has_hidden_frame"] is True:
            hits.append(("page.hidden_frame", f"{host}: hidden frame"))
        links, external = int(feats["link_count"]), int(feats["external_link_count"])
        if links >= _MIN_LINKS and external * _RATIO_DEN >= links * _RATIO_NUM:
            evidence = f"{host}: {external} of {links} links go to another registered domain"
            hits.append(("page.mostly_external_links", evidence))
        return hits, url
    except (ValueError, TypeError, KeyError, AttributeError):
        return [], None
