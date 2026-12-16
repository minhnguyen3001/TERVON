import time

from tervon.intake.domains import registered_domain


def test_registered_domain_cases() -> None:
    cases = {
        "a.b.co.uk": "b.co.uk",
        "x.github.io": "x.github.io",  # private-section suffix: each user site is its own owner
        "a.x.github.io": "x.github.io",
        "WWW.Example.COM": "example.com",
        "example.com.": "example.com",  # trailing dot
        "bücher.de": "xn--bcher-kva.de",
        "shop.BÜCHER.de": "xn--bcher-kva.de",
        "xn--bcher-kva.de": "xn--bcher-kva.de",
        "XN--BCHER-KVA.DE": "xn--bcher-kva.de",
        "bücher。de": "xn--bcher-kva.de",  # ideographic full stop maps to "."
        "faß.de": "xn--fa-hia.de",  # IDNA 2008: ß is kept, not mapped to "ss"
        "a.b.公司.cn": "b.xn--55qx5d.cn",  # Unicode suffix rule
        "shop.пример.рф": "xn--e1afmkfd.xn--p1ai",
        "a.b.c.kawasaki.jp": "b.c.kawasaki.jp",  # wildcard *.kawasaki.jp
        "a.city.kawasaki.jp": "city.kawasaki.jp",  # exception !city.kawasaki.jp
        "foo.bar.unknowntld": "bar.unknowntld",  # default rule "*"
        "1.2.3.4": None,
        "::1": None,
        "[2001:db8::1]": None,
        "1.2.3.4.": None,
        "999.1.1.1": None,  # numeric last label is never a registrable name
        "com": None,
        "co.uk": None,
        "github.io": None,
        "": None,
        ".": None,
        "a..com": None,
        "pay‍pal.com": None,  # ZWJ outside its allowed context: invalid under IDNA 2008
        "a_b.com": None,
        "-a.com": None,
        "a" * 64 + ".com": None,
    }
    for host, expected in cases.items():
        assert registered_domain(host) == expected, host


def test_registered_domain_adversarial_input_is_fast() -> None:
    hosts = [
        "a." * 1000 + "com",
        "ü" * 2000,
        ("x" * 63 + ".") * 30 + "kawasaki.jp",
        "[" * 2000,
        ":" * 2000,
        "\U0010ffff" * 2000,
    ]
    start = time.monotonic()
    for host in hosts:
        for _ in range(50):
            registered_domain(host)
    assert time.monotonic() - start < 2.0
